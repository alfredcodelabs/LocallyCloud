//! Apply validated S3 lifecycle configurations to native object and upload metadata.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::str::FromStr;

use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

use crate::error::S3Error;
use crate::ops::{bucket_configuration::parse_lifecycle, persist_delete_marker};
use crate::store::{
    AccountStore, BucketState, StoredObject, StoredVersion, VersionValue, VersioningState,
};
use crate::xml::XmlNode;

const NULL_VERSION: &str = "null";
const MINIMUM_TRANSITION_SIZE_BYTES: usize = 128 * 1024;

pub(crate) struct Rules(Vec<Rule>);

struct Rule {
    filter: Filter,
    actions: Vec<Action>,
}

#[derive(Default)]
struct Filter {
    prefix: String,
    tags: BTreeMap<String, String>,
    greater_than: Option<u64>,
    less_than: Option<u64>,
}

enum Action {
    Expire(Schedule),
    ExpireMarker,
    Transition(Schedule, StorageClass),
    ExpireNoncurrent(Noncurrent),
    TransitionNoncurrent(Noncurrent, StorageClass),
    AbortUpload(u32),
}

struct Noncurrent {
    days: u32,
    newer: usize,
}

enum Schedule {
    Days(u32),
    Date(OffsetDateTime),
}

// For conflicting transitions on the same day, prefer colder classes, with
// Intelligent-Tiering preferred except over Glacier Flexible and Deep Archive.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StorageClass {
    Standard,
    StandardIa,
    OneZoneIa,
    GlacierInstant,
    IntelligentTiering,
    Glacier,
    DeepArchive,
}

impl StorageClass {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "STANDARD" => Some(Self::Standard),
            "STANDARD_IA" => Some(Self::StandardIa),
            "ONEZONE_IA" => Some(Self::OneZoneIa),
            "GLACIER_IR" => Some(Self::GlacierInstant),
            "INTELLIGENT_TIERING" => Some(Self::IntelligentTiering),
            "GLACIER" => Some(Self::Glacier),
            "DEEP_ARCHIVE" => Some(Self::DeepArchive),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "STANDARD",
            Self::StandardIa => "STANDARD_IA",
            Self::OneZoneIa => "ONEZONE_IA",
            Self::GlacierInstant => "GLACIER_IR",
            Self::IntelligentTiering => "INTELLIGENT_TIERING",
            Self::Glacier => "GLACIER",
            Self::DeepArchive => "DEEP_ARCHIVE",
        }
    }

    fn allows_transition_to(self, target: Self) -> bool {
        use StorageClass::*;
        match self {
            Standard => target != Standard,
            StandardIa => !matches!(target, Standard | StandardIa),
            IntelligentTiering => {
                matches!(target, OneZoneIa | GlacierInstant | Glacier | DeepArchive)
            }
            OneZoneIa | GlacierInstant => matches!(target, Glacier | DeepArchive),
            Glacier => target == DeepArchive,
            DeepArchive => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Remove,
    Transition(StorageClass),
    CreateMarker,
}

#[derive(Default)]
struct Decision(Option<(OffsetDateTime, Outcome)>);

impl Decision {
    fn consider(&mut self, due: Option<OffsetDateTime>, outcome: Outcome, now: OffsetDateTime) {
        let Some(due) = due.filter(|due| *due <= now) else {
            return;
        };
        let precedence = |outcome| match outcome {
            Outcome::Remove => (0, Reverse(StorageClass::Standard)),
            Outcome::Transition(class) => (1, Reverse(class)),
            Outcome::CreateMarker => (2, Reverse(StorageClass::Standard)),
        };
        if self.0.is_none_or(|(other_due, other)| {
            (due, precedence(outcome)) < (other_due, precedence(other))
        }) {
            self.0 = Some((due, outcome));
        }
    }

    fn outcome(self) -> Option<Outcome> {
        self.0.map(|(_, outcome)| outcome)
    }
}

impl Rules {
    pub(crate) fn parse(xml: &str) -> Result<Self, S3Error> {
        let root = parse_lifecycle(xml.as_bytes())?;
        let mut rules = root
            .children
            .iter()
            .filter(|rule| text(rule, "Status") == Some("Enabled"))
            .map(Rule::parse)
            .collect::<Result<Vec<_>, _>>()?;
        rules.retain(|rule| !rule.actions.is_empty());
        Ok(Self(rules))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn apply_object(
        &self,
        store: &AccountStore,
        bucket: &mut BucketState,
        key: &str,
        now: OffsetDateTime,
    ) -> bool {
        let chain = bucket
            .versions
            .get(key)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let current = chain.first();
        if let [marker] = chain {
            if matches!(marker.value, VersionValue::DeleteMarker)
                && self.expires_marker(key, marker, now)
                && match &marker.marker_replication {
                    Some(crate::replication::MarkerReplication::Tracked(status)) => {
                        !status.blocks_lifecycle()
                    }
                    Some(crate::replication::MarkerReplication::NotReplicated) => true,
                    // Older state lacks the marker's delivery outcome.
                    None => bucket.replication.as_ref().is_none_or(|config| {
                        config.matching(key, &BTreeMap::new(), true).is_empty()
                    }),
                }
            {
                bucket.versions.remove(key);
                bucket.objects.remove(key);
                return true;
            }
        }
        let current_outcome = bucket.objects.get(key).and_then(|object| {
            let expire_as = match bucket.versioning {
                VersioningState::NeverEnabled => (!locked(object, now)).then_some(Outcome::Remove),
                VersioningState::Enabled => Some(Outcome::CreateMarker),
                VersioningState::Suspended => {
                    // A null delete marker replaces the existing null object, even
                    // when another version is current. Preserve protected versions.
                    let replaces_protected = chain.iter().any(|version| {
                        version.id == NULL_VERSION
                            && version_object(version)
                                .is_some_and(|obj| locked(obj, now) || obj.blocks_lifecycle())
                    }) || (current.is_none() && locked(object, now));
                    (!replaces_protected).then_some(match current {
                        Some(version) if version.id != NULL_VERSION => Outcome::CreateMarker,
                        _ => Outcome::Remove,
                    })
                }
            };
            self.current(key, object, expire_as, now)
        });
        let mut changes = Vec::new();
        let mut newer_noncurrent = 0;
        for (offset, pair) in chain.windows(2).enumerate() {
            let [successor, version] = pair else { continue };
            let Some(object) = version_object(version) else {
                continue;
            };
            if let Some(outcome) =
                self.noncurrent(key, object, successor.last_modified, newer_noncurrent, now)
            {
                changes.push((offset + 1, outcome));
            }
            newer_noncurrent += 1;
        }
        let changed_versions = !changes.is_empty();
        if changed_versions {
            if let Some(chain) = bucket.versions.get_mut(key) {
                let mut index = 0;
                let mut changes = changes.into_iter().peekable();
                chain.retain_mut(|version| {
                    let this_index = index;
                    index += 1;
                    let Some((_, outcome)) = changes.next_if(|(index, _)| *index == this_index)
                    else {
                        return true;
                    };
                    match outcome {
                        Outcome::Remove => false,
                        Outcome::Transition(class) => {
                            if let VersionValue::Object(object) = &mut version.value {
                                object.storage_class = class.as_str().into();
                            }
                            true
                        }
                        Outcome::CreateMarker => true,
                    }
                });
            }
        }
        match current_outcome {
            Some(Outcome::Remove | Outcome::CreateMarker) => {
                if bucket.versioning == VersioningState::Enabled
                    && current_was_untracked(bucket, key)
                {
                    if let Some(object) = bucket.objects.get(key).cloned() {
                        bucket.versions.insert(
                            key.into(),
                            vec![StoredVersion {
                                id: NULL_VERSION.into(),
                                last_modified: object.last_modified,
                                value: VersionValue::Object(Box::new(object)),
                                marker_replication: None,
                            }],
                        );
                    }
                }
                let utc_date = now.to_offset(UtcOffset::UTC).date();
                let marker_time = utc_date.with_time(Time::MIDNIGHT).assume_utc();
                persist_delete_marker(store, bucket, key, marker_time);
                true
            }
            Some(Outcome::Transition(class)) => {
                if let Some(object) = bucket.objects.get_mut(key) {
                    object.storage_class = class.as_str().into();
                }
                if let Some(version) = bucket
                    .versions
                    .get_mut(key)
                    .and_then(|chain| chain.first_mut())
                {
                    if let VersionValue::Object(object) = &mut version.value {
                        object.storage_class = class.as_str().into();
                    }
                }
                true
            }
            None => changed_versions,
        }
    }

    pub(crate) fn apply_upload(
        &self,
        bucket: &mut BucketState,
        id: &str,
        now: OffsetDateTime,
    ) -> bool {
        let Some(upload) = bucket.uploads.get(id) else {
            return false;
        };
        let due = self
            .0
            .iter()
            .filter(|rule| rule.filter.matches_key_only(&upload.key))
            .flat_map(|rule| &rule.actions)
            .any(|action| match action {
                Action::AbortUpload(days) => {
                    day_due(upload.initiated, *days).is_some_and(|due| due <= now)
                }
                _ => false,
            });
        due && bucket.uploads.remove(id).is_some()
    }

    fn expires_marker(&self, key: &str, marker: &StoredVersion, now: OffsetDateTime) -> bool {
        self.0
            .iter()
            .filter(|rule| rule.filter.matches_key_only(key))
            .flat_map(|rule| &rule.actions)
            .any(|action| match action {
                Action::ExpireMarker => true,
                Action::Expire(schedule) => schedule
                    .due(marker.last_modified)
                    .is_some_and(|due| due <= now),
                _ => false,
            })
    }

    fn current(
        &self,
        key: &str,
        object: &StoredObject,
        expire_as: Option<Outcome>,
        now: OffsetDateTime,
    ) -> Option<Outcome> {
        if object.blocks_lifecycle() {
            return None;
        }
        let mut decision = Decision::default();
        let source_class = StorageClass::parse(&object.storage_class);
        for rule in self
            .0
            .iter()
            .filter(|rule| rule.filter.matches_object(key, object))
        {
            for action in &rule.actions {
                match action {
                    Action::Expire(schedule) => {
                        if let Some(outcome) = expire_as {
                            decision.consider(schedule.due(object.last_modified), outcome, now);
                        }
                    }
                    Action::Transition(schedule, class)
                        if rule.filter.can_transition(object, source_class, *class) =>
                    {
                        decision.consider(
                            schedule.due(object.last_modified),
                            Outcome::Transition(*class),
                            now,
                        );
                    }
                    _ => {}
                }
            }
        }
        decision.outcome()
    }

    fn noncurrent(
        &self,
        key: &str,
        object: &StoredObject,
        successor_time: OffsetDateTime,
        newer: usize,
        now: OffsetDateTime,
    ) -> Option<Outcome> {
        if object.blocks_lifecycle() {
            return None;
        }
        let mut decision = Decision::default();
        let source_class = StorageClass::parse(&object.storage_class);
        for rule in self
            .0
            .iter()
            .filter(|rule| rule.filter.matches_object(key, object))
        {
            for action in &rule.actions {
                match action {
                    Action::ExpireNoncurrent(when)
                        if newer >= when.newer && !locked(object, now) =>
                    {
                        decision.consider(day_due(successor_time, when.days), Outcome::Remove, now);
                    }
                    Action::TransitionNoncurrent(when, class)
                        if newer >= when.newer
                            && rule.filter.can_transition(object, source_class, *class) =>
                    {
                        decision.consider(
                            day_due(successor_time, when.days),
                            Outcome::Transition(*class),
                            now,
                        );
                    }
                    _ => {}
                }
            }
        }
        decision.outcome()
    }
}

fn current_was_untracked(bucket: &BucketState, key: &str) -> bool {
    bucket.versions.get(key).is_none_or(Vec::is_empty)
}

fn version_object(version: &StoredVersion) -> Option<&StoredObject> {
    match &version.value {
        VersionValue::Object(object) => Some(object),
        VersionValue::DeleteMarker => None,
    }
}

fn locked(object: &StoredObject, now: OffsetDateTime) -> bool {
    object.legal_hold
        || object
            .retention
            .as_ref()
            .is_some_and(|retention| retention.retain_until > now)
}

fn day_due(since: OffsetDateTime, days: u32) -> Option<OffsetDateTime> {
    let on = since
        .to_offset(UtcOffset::UTC)
        .date()
        .checked_add(time::Duration::days(i64::from(days)))?;
    Some(PrimitiveDateTime::new(on.next_day()?, Time::MIDNIGHT).assume_utc())
}

impl Rule {
    fn parse(rule: &XmlNode) -> Result<Self, S3Error> {
        let filter = Filter::parse(rule)?;
        let mut actions = Vec::new();
        for node in &rule.children {
            let action = match node.name.as_str() {
                "Expiration" => {
                    if let Some(enabled) = number::<bool>(node, "ExpiredObjectDeleteMarker")? {
                        if !enabled {
                            continue;
                        }
                        Action::ExpireMarker
                    } else {
                        Action::Expire(Schedule::parse(node)?)
                    }
                }
                "Transition" => Action::Transition(Schedule::parse(node)?, storage_class(node)?),
                "NoncurrentVersionExpiration" => Action::ExpireNoncurrent(Noncurrent::parse(node)?),
                "NoncurrentVersionTransition" => {
                    Action::TransitionNoncurrent(Noncurrent::parse(node)?, storage_class(node)?)
                }
                "AbortIncompleteMultipartUpload" => Action::AbortUpload(
                    number(node, "DaysAfterInitiation")?.ok_or(S3Error::MalformedXML)?,
                ),
                _ => continue,
            };
            actions.push(action);
        }
        Ok(Self { filter, actions })
    }
}

impl Filter {
    fn parse(rule: &XmlNode) -> Result<Self, S3Error> {
        let Some(filter) = child(rule, "Filter") else {
            return Ok(Self {
                prefix: text(rule, "Prefix").unwrap_or_default().into(),
                ..Self::default()
            });
        };
        let filter = child(filter, "And").unwrap_or(filter);
        let tags = filter
            .children
            .iter()
            .filter(|node| node.name == "Tag")
            .map(|node| {
                Ok((
                    text(node, "Key").ok_or(S3Error::MalformedXML)?.into(),
                    text(node, "Value").ok_or(S3Error::MalformedXML)?.into(),
                ))
            })
            .collect::<Result<_, S3Error>>()?;
        Ok(Self {
            prefix: text(filter, "Prefix").unwrap_or_default().into(),
            tags,
            greater_than: number(filter, "ObjectSizeGreaterThan")?,
            less_than: number(filter, "ObjectSizeLessThan")?,
        })
    }

    fn matches_object(&self, key: &str, object: &StoredObject) -> bool {
        let size = object.size() as u64;
        key.starts_with(&self.prefix)
            && self.greater_than.is_none_or(|minimum| size > minimum)
            && self.less_than.is_none_or(|maximum| size < maximum)
            && self
                .tags
                .iter()
                .all(|(key, value)| object.tags.get(key) == Some(value))
    }

    fn matches_key_only(&self, key: &str) -> bool {
        self.tags.is_empty() && !self.has_size_filter() && key.starts_with(&self.prefix)
    }

    fn has_size_filter(&self) -> bool {
        self.greater_than.is_some() || self.less_than.is_some()
    }

    fn can_transition(
        &self,
        object: &StoredObject,
        source_class: Option<StorageClass>,
        target: StorageClass,
    ) -> bool {
        (self.has_size_filter() || object.size() >= MINIMUM_TRANSITION_SIZE_BYTES)
            && source_class.is_some_and(|class| class.allows_transition_to(target))
    }
}

impl Schedule {
    fn parse(node: &XmlNode) -> Result<Self, S3Error> {
        if let Some(days) = number(node, "Days")? {
            return Ok(Self::Days(days));
        }
        let date = text(node, "Date").ok_or(S3Error::MalformedXML)?;
        OffsetDateTime::parse(date, &Rfc3339)
            .map(Self::Date)
            .map_err(|_| S3Error::MalformedXML)
    }

    fn due(&self, since: OffsetDateTime) -> Option<OffsetDateTime> {
        match self {
            Self::Days(days) => day_due(since, *days),
            Self::Date(date) => Some(*date),
        }
    }
}

impl Noncurrent {
    fn parse(node: &XmlNode) -> Result<Self, S3Error> {
        Ok(Self {
            days: number(node, "NoncurrentDays")?.ok_or(S3Error::MalformedXML)?,
            newer: number(node, "NewerNoncurrentVersions")?.unwrap_or_default(),
        })
    }
}

fn storage_class(node: &XmlNode) -> Result<StorageClass, S3Error> {
    text(node, "StorageClass")
        .and_then(StorageClass::parse)
        .ok_or(S3Error::MalformedXML)
}

fn child<'a>(node: &'a XmlNode, name: &str) -> Option<&'a XmlNode> {
    node.children.iter().find(|child| child.name == name)
}

fn text<'a>(node: &'a XmlNode, name: &str) -> Option<&'a str> {
    child(node, name).map(|child| child.text.as_str())
}

fn number<T: FromStr>(node: &XmlNode, name: &str) -> Result<Option<T>, S3Error> {
    text(node, name)
        .map(|value| value.parse().map_err(|_| S3Error::MalformedXML))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{MultipartUpload, RetentionMode, ServerSideEncryption, StoredBody};
    use bytes::Bytes;
    use tokio::sync::OwnedRwLockWriteGuard;

    fn timestamp(value: &str) -> OffsetDateTime {
        OffsetDateTime::parse(value, &Rfc3339).unwrap()
    }

    fn rules(contents: &str) -> Rules {
        Rules::parse(&format!(
            "<LifecycleConfiguration><Rule><Status>Enabled</Status>{contents}</Rule></LifecycleConfiguration>"
        )).unwrap()
    }

    async fn bucket(
        versioning: VersioningState,
    ) -> (AccountStore, OwnedRwLockWriteGuard<BucketState>) {
        let store = AccountStore::new();
        store
            .create("000000000000", "lifecycle", "us-east-1", false)
            .unwrap();
        let mut bucket = store
            .get("000000000000", "lifecycle")
            .unwrap()
            .write_owned()
            .await;
        bucket.versioning = versioning;
        (store, bucket)
    }

    fn object(now: OffsetDateTime) -> StoredObject {
        StoredObject {
            body: StoredBody::Inline(Bytes::from_static(b"data")),
            etag: "etag".into(),
            checksums: Default::default(),
            content_type: "text/plain".into(),
            last_modified: now,
            metadata: Default::default(),
            storage_class: "STANDARD".into(),
            tags: BTreeMap::from([("archive".into(), "yes".into())]),
            retention: None,
            legal_hold: false,
            encryption: ServerSideEncryption::default(),
            parts: Vec::new(),
            multipart_upload: None,
            replication_status: None,
        }
    }

    fn put(bucket: &mut BucketState, key: &str, id: &str, object: StoredObject) {
        bucket.objects.insert(key.into(), object.clone());
        bucket.versions.entry(key.into()).or_default().insert(
            0,
            StoredVersion {
                id: id.into(),
                last_modified: object.last_modified,
                value: VersionValue::Object(Box::new(object)),
                marker_replication: None,
            },
        );
    }

    #[tokio::test]
    async fn transitions_matching_filtered_objects_at_the_utc_day_boundary() {
        let (store, mut bucket) = bucket(VersioningState::NeverEnabled).await;
        let rule = rules(concat!(
            "<Filter><And><Prefix>logs/</Prefix><Tag><Key>archive</Key><Value>yes</Value></Tag>",
            "<ObjectSizeGreaterThan>3</ObjectSizeGreaterThan><ObjectSizeLessThan>5</ObjectSizeLessThan></And></Filter>",
            "<Transition><Days>1</Days><StorageClass>GLACIER</StorageClass></Transition>"
        ));
        let created = timestamp("2026-12-10T13:00:00Z");
        put(&mut bucket, "logs/good", NULL_VERSION, object(created));
        let mut untagged = object(created);
        untagged.tags.clear();
        put(&mut bucket, "logs/untagged", NULL_VERSION, untagged);
        put(&mut bucket, "other", NULL_VERSION, object(created));
        assert!(!rule.apply_object(
            &store,
            &mut bucket,
            "logs/good",
            timestamp("2026-12-11T23:59:00Z")
        ));
        let due = timestamp("2026-12-12T00:00:00Z");
        assert!(rule.apply_object(&store, &mut bucket, "logs/good", due));
        assert!(!rule.apply_object(&store, &mut bucket, "logs/good", due));
        assert!(!rule.apply_object(&store, &mut bucket, "logs/untagged", due));
        assert!(!rule.apply_object(&store, &mut bucket, "other", due));
        let current = &bucket.objects["logs/good"];
        let version = version_object(&bucket.versions["logs/good"][0]).unwrap();
        assert_eq!(current.storage_class, "GLACIER");
        assert_eq!(version.storage_class, current.storage_class);
        assert_eq!(current.last_modified, created);
    }

    #[tokio::test]
    async fn expiration_preserves_object_lock_and_creates_delete_marker() {
        let (store, mut bucket) = bucket(VersioningState::Enabled).await;
        let rule = rules(concat!(
            "<Expiration><Days>1</Days></Expiration>",
            "<NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration>"
        ));
        let mut retained = object(timestamp("2026-12-10T10:00:00Z"));
        retained.retention = Some(crate::store::ObjectRetention {
            mode: RetentionMode::Compliance,
            retain_until: timestamp("2026-12-20T00:00:00Z"),
        });
        put(&mut bucket, "key", "original", retained);
        assert!(rule.apply_object(
            &store,
            &mut bucket,
            "key",
            timestamp("2026-12-12T12:00:00Z")
        ));
        assert!(!bucket.objects.contains_key("key"));
        let chain = &bucket.versions["key"];
        assert_eq!(chain.len(), 2);
        assert!(matches!(chain[0].value, VersionValue::DeleteMarker));
        assert_eq!(chain[0].last_modified, timestamp("2026-12-12T00:00:00Z"));
        assert!(!rule.apply_object(
            &store,
            &mut bucket,
            "key",
            timestamp("2026-12-19T00:00:00Z")
        ));
        assert!(rule.apply_object(
            &store,
            &mut bucket,
            "key",
            timestamp("2026-12-20T00:00:00Z")
        ));
        assert_eq!(bucket.versions["key"].len(), 1);
        assert!(rule.apply_object(
            &store,
            &mut bucket,
            "key",
            timestamp("2026-12-20T00:00:00Z")
        ));
        assert!(!bucket.versions.contains_key("key"));
    }

    #[tokio::test]
    async fn noncurrent_retention_uses_successor_age_and_newer_noncurrent_count() {
        let (store, mut bucket) = bucket(VersioningState::Enabled).await;
        let rule = rules(concat!(
            "<Filter/>",
            "<NoncurrentVersionExpiration><NoncurrentDays>2</NoncurrentDays>",
            "<NewerNoncurrentVersions>1</NewerNoncurrentVersions></NoncurrentVersionExpiration>"
        ));
        put(
            &mut bucket,
            "key",
            "oldest",
            object(timestamp("2026-01-01T00:00:00Z")),
        );
        put(
            &mut bucket,
            "key",
            "previous",
            object(timestamp("2026-12-10T14:00:00Z")),
        );
        put(
            &mut bucket,
            "key",
            "current",
            object(timestamp("2026-12-11T14:00:00Z")),
        );
        assert!(!rule.apply_object(
            &store,
            &mut bucket,
            "key",
            timestamp("2026-12-12T23:59:00Z")
        ));
        assert!(rule.apply_object(
            &store,
            &mut bucket,
            "key",
            timestamp("2026-12-13T00:00:00Z")
        ));
        let ids: Vec<_> = bucket.versions["key"]
            .iter()
            .map(|version| version.id.as_str())
            .collect();
        assert_eq!(ids, ["current", "previous"]);
    }

    #[tokio::test]
    async fn suspended_expiration_replaces_only_the_null_version() {
        let (store, mut bucket) = bucket(VersioningState::Suspended).await;
        let rule = rules("<Expiration><Days>1</Days></Expiration>");
        put(
            &mut bucket,
            "key",
            "older",
            object(timestamp("2026-01-01T00:00:00Z")),
        );
        put(
            &mut bucket,
            "key",
            NULL_VERSION,
            object(timestamp("2026-12-10T14:00:00Z")),
        );
        assert!(rule.apply_object(
            &store,
            &mut bucket,
            "key",
            timestamp("2026-12-13T00:00:00Z")
        ));
        let chain = &bucket.versions["key"];
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].id, NULL_VERSION);
        assert!(matches!(chain[0].value, VersionValue::DeleteMarker));
        assert_eq!(chain[1].id, "older");
        assert!(!bucket.objects.contains_key("key"));
    }

    #[tokio::test]
    async fn expiration_waits_for_current_and_noncurrent_replication() {
        use crate::replication::Status;

        let (store, mut bucket) = bucket(VersioningState::Enabled).await;
        let rule = rules(concat!(
            "<Expiration><Days>1</Days></Expiration>",
            "<NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration>"
        ));
        let mut failed = object(timestamp("2026-12-10T10:00:00Z"));
        failed.replication_status = Some(Status::Failed);
        put(&mut bucket, "key", "older", failed);
        let mut pending = object(timestamp("2026-12-11T10:00:00Z"));
        pending.replication_status = Some(Status::Pending {
            destinations: ["replica".to_owned()].into_iter().collect(),
            failed: false,
        });
        put(&mut bucket, "key", "current", pending);
        let now = timestamp("2026-12-20T00:00:00Z");
        assert!(!rule.apply_object(&store, &mut bucket, "key", now));
        assert_eq!(bucket.versions["key"].len(), 2);

        bucket.objects.get_mut("key").unwrap().replication_status = Some(Status::Completed);
        for version in bucket.versions.get_mut("key").unwrap() {
            if let VersionValue::Object(object) = &mut version.value {
                object.replication_status = Some(Status::Completed);
            }
        }
        assert!(rule.apply_object(&store, &mut bucket, "key", now));
        let chain = &bucket.versions["key"];
        assert_eq!(chain.len(), 2);
        assert!(matches!(chain[0].value, VersionValue::DeleteMarker));
        assert_eq!(chain[1].id, "current");
    }

    #[tokio::test]
    async fn expires_markers_after_replication_finishes() {
        use crate::replication::{Configuration, MarkerReplication, Status};

        let (store, mut bucket) = bucket(VersioningState::Enabled).await;
        bucket.replication = Some(
            Configuration::parse(
                concat!(
            "<ReplicationConfiguration><Role>arn:aws:iam::000000000000:role/replicator</Role>",
            "<Rule><Prefix></Prefix><Status>Enabled</Status>",
            "<Destination><Bucket>arn:aws:s3:::replica</Bucket></Destination></Rule>",
            "</ReplicationConfiguration>"
        )
                .as_bytes(),
            )
            .unwrap(),
        );
        let rule = rules(
            "<Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>",
        );
        let created = timestamp("2026-12-10T09:00:00Z");
        let now = timestamp("2026-12-12T09:00:00Z");
        for (key, replication, expires) in [
            ("legacy", None, false),
            ("local", Some(MarkerReplication::NotReplicated), true),
            (
                "completed",
                Some(MarkerReplication::Tracked(Status::Completed)),
                true,
            ),
            (
                "replica",
                Some(MarkerReplication::Tracked(Status::Replica)),
                true,
            ),
            (
                "failed",
                Some(MarkerReplication::Tracked(Status::Failed)),
                false,
            ),
            (
                "pending",
                Some(MarkerReplication::Tracked(Status::Pending {
                    destinations: ["replica".into()].into_iter().collect(),
                    failed: false,
                })),
                false,
            ),
        ] {
            persist_delete_marker(&store, &mut bucket, key, created);
            bucket.versions.get_mut(key).unwrap()[0].marker_replication = replication;
            assert_eq!(
                rule.apply_object(&store, &mut bucket, key, now),
                expires,
                "{key}"
            );
            assert_eq!(bucket.versions.contains_key(key), !expires, "{key}");
        }
    }

    #[tokio::test]
    async fn expires_lone_marker_and_aborts_only_matching_uploads_past_due() {
        let (store, mut bucket) = bucket(VersioningState::Enabled).await;
        let rule = rules(concat!(
            "<Filter><Prefix>temporary/</Prefix></Filter>",
            "<Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>",
            "<AbortIncompleteMultipartUpload><DaysAfterInitiation>2</DaysAfterInitiation></AbortIncompleteMultipartUpload>"
        ));
        let started = timestamp("2026-12-10T09:00:00Z");
        persist_delete_marker(&store, &mut bucket, "temporary/marker", started);
        for (id, key) in [("one", "temporary/file"), ("two", "permanent/file")] {
            bucket.uploads.insert(
                id.into(),
                MultipartUpload {
                    id: id.into(),
                    key: key.into(),
                    initiated: started,
                    content_type: "application/octet-stream".into(),
                    metadata: Default::default(),
                    storage_class: "STANDARD".into(),
                    tags: Default::default(),
                    retention: None,
                    legal_hold: false,
                    encryption: ServerSideEncryption::default(),
                    key_envelope: None,
                    parts: Default::default(),
                    parts_revision: 0,
                },
            );
        }
        assert!(!rule.apply_upload(&mut bucket, "one", timestamp("2026-12-12T23:59:00Z")));
        let due = timestamp("2026-12-13T00:00:00Z");
        assert!(rule.apply_upload(&mut bucket, "one", due));
        assert!(!rule.apply_upload(&mut bucket, "two", due));
        assert!(rule.apply_object(&store, &mut bucket, "temporary/marker", due));
        assert!(!bucket.versions.contains_key("temporary/marker"));
    }
}

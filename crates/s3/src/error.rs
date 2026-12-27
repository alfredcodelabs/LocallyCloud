//! S3 error model rendered as the S3 REST-XML error document.
//!
//! S3 errors are a bare `<Error>` root document (not the Query `<ErrorResponse>` wrapper),
//! so they are rendered here rather than through the generic Core mapper. `304 Not Modified`
//! is status-only with no body.

use axum::body::Body;
use axum::response::Response;
use locallycloud_core::integration::authorization::Refusal;
use locallycloud_core::observability::log_service_error;

use crate::xml::escape;

/// Safe diagnostics for opening S3 state before the server accepts requests.
#[derive(Debug, thiserror::Error)]
pub enum S3StartupError {
    #[error("Check the local S3 endpoint hostname.")]
    Endpoint,
    #[error("Check the S3 settings in the LocallyCloud configuration.")]
    Configuration,
    #[error("Check the configured master key and the S3 storage key in the state database.")]
    StorageKey,
    #[error("Check the S3 Multi-Region Access Point records in the state database.")]
    AccessPointState,
    #[error("Check that the S3 blob directory beside the state database is private, writable, and not a symlink.")]
    BlobDirectory,
    #[error("Open the state with a LocallyCloud version that supports its S3 metadata format.")]
    MetadataVersion,
    #[error("The older S3 metadata snapshot could not be decoded. Keep the original database and check it against the version that wrote it.")]
    LegacySnapshot,
    #[error("Check the S3 metadata schema and write access to the state database.")]
    MetadataInitialization,
    #[error("Check the S3 metadata and blob files against the same state backup.")]
    MetadataRestore,
    #[error("Check the S3 notification outbox in the state database.")]
    NotificationOutbox,
}

impl S3StartupError {
    pub fn cause_code(&self) -> &'static str {
        match self {
            Self::Endpoint => "s3_invalid_endpoint",
            Self::Configuration => "s3_invalid_configuration",
            Self::StorageKey => "s3_storage_key_unavailable",
            Self::AccessPointState => "s3_access_point_state_failed",
            Self::BlobDirectory => "s3_blob_directory_unavailable",
            Self::MetadataVersion => "s3_metadata_version_unsupported",
            Self::LegacySnapshot => "s3_legacy_snapshot_invalid",
            Self::MetadataInitialization => "s3_metadata_initialization_failed",
            Self::MetadataRestore => "s3_metadata_restore_failed",
            Self::NotificationOutbox => "s3_notification_outbox_failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum S3Error {
    #[error("The specified bucket does not exist")]
    NoSuchBucket,
    #[error("The bucket policy does not exist")]
    NoSuchBucketPolicy,
    #[error("The CORS configuration does not exist")]
    NoSuchCORSConfiguration,
    #[error("The public access block configuration was not found")]
    NoSuchPublicAccessBlockConfiguration,
    #[error("The TagSet does not exist")]
    NoSuchTagSet,
    #[error("The lifecycle configuration does not exist")]
    NoSuchLifecycleConfiguration,
    #[error("The replication configuration was not found")]
    ReplicationConfigurationNotFoundError,
    #[error("Object Lock configuration does not exist for this bucket")]
    ObjectLockConfigurationNotFoundError,
    #[error("The specified bucket does not have a website configuration")]
    NoSuchWebsiteConfiguration,
    #[error("The bucket ownership controls were not found")]
    OwnershipControlsNotFoundError,
    #[error("The bucket does not allow ACLs")]
    AccessControlListNotSupported,
    #[error("Bucket cannot have ACLs set with ObjectOwnership's BucketOwnerEnforced setting")]
    InvalidBucketAclWithObjectOwnership,
    #[error("The specified key does not exist.")]
    NoSuchKey,
    #[error("The specified key does not exist.")]
    NoSuchKeyDeleteMarker,
    #[error("The specified method is not allowed against this resource.")]
    DeleteMarkerVersion(String),
    #[error("The specified multipart upload does not exist.")]
    NoSuchUpload,
    #[error("The specified multipart upload part does not exist.")]
    NoSuchPart,
    #[error("The operation is not valid for the object storage class.")]
    InvalidObjectState,
    #[error("Your previous request to create the named bucket succeeded and you already own it.")]
    BucketAlreadyOwnedByYou,
    #[error("The requested bucket name is not available.")]
    BucketAlreadyExists,
    #[error("The bucket you tried to delete is not empty")]
    BucketNotEmpty,
    #[error("The specified bucket is not valid.")]
    InvalidBucketName,
    #[error("The specified location-constraint is not valid")]
    InvalidLocationConstraint,
    #[error("The request signature version is not supported")]
    UnsupportedSignature,
    #[error("The specified Multi-Region Access Point does not exist")]
    NoSuchMultiRegionAccessPoint,
    #[error("The specified request was not found")]
    NoSuchAsyncRequest,
    #[error(
        "Your Multi-Region Access Point idempotency token was already used for a different request"
    )]
    ClientTokenConflict,
    #[error("Please reduce your request rate")]
    SlowDown,
    #[error("The bucket you tried to delete has access points attached. Delete your access points before deleting your bucket.")]
    BucketHasAccessPointsAttached,
    #[error("At least one of the pre-conditions you specified did not hold")]
    PreconditionFailed,
    #[error("Not Modified")]
    NotModified,
    #[error("The bucket you are attempting to access must be addressed using the specified endpoint. Please send all future requests to this endpoint.")]
    PermanentRedirect { endpoint: String },
    #[error("The requested range is not satisfiable")]
    InvalidRange,
    #[error("The Content-MD5 you specified did not match what we received.")]
    BadDigest,
    #[error("The Content-MD5 you specified is not valid.")]
    InvalidDigest,
    #[error("Your proposed upload exceeds the maximum allowed object size.")]
    EntityTooLarge,
    #[error("Your proposed upload is smaller than the minimum allowed object size.")]
    EntityTooSmall,
    #[error("One or more of the specified parts could not be found.")]
    InvalidPart,
    #[error("The list of parts was not in ascending order.")]
    InvalidPartOrder,
    #[error("The specified method is not allowed against this resource.")]
    MethodNotAllowed,
    #[error("{0}")]
    MalformedPolicy(String),
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    InvalidRequest(String),
    #[error("{0}")]
    InvalidRequestParameter(String),
    #[error("{0}")]
    InvalidExpression(String),
    #[error("{0}")]
    UnsupportedSqlOperation(String),
    #[error(
        "The SQL expression is too long: The maximum byte-length for the SQL expression is {} KB.",
        crate::select::MAX_EXPRESSION_BYTES / 1024
    )]
    ExpressionTooLong,
    #[error("Failed to parse SQL expression, try reducing complexity. For example, reduce number of operators used.")]
    MaxOperatorsExceeded,
    #[error("{0}")]
    CsvParsingError(String),
    #[error("{0}")]
    JsonParsingError(String),
    #[error("The XML you provided was not well-formed or did not validate against our schema.")]
    MalformedXML,
    #[error("The authorization query parameters are invalid")]
    AuthorizationQueryParametersError,
    #[error("The TagSet does not meet the requirements")]
    InvalidTag,
    #[error("CORS Response: This CORS request is not allowed")]
    AccessForbidden,
    #[error("Access Denied")]
    AccessDenied,
    /// A same-account IAM denial with the explanation S3 returns since its enhanced messages.
    #[error("{0}")]
    AccessDeniedExplained(String),
    #[error("Legacy SSE-KMS data requires offline migrate-s3-encryption before authorized reads")]
    LegacyKmsMigrationRequired,
    #[error("The specified KMS key is not enabled")]
    KmsDisabled,
    #[error("The state of the specified KMS key is not valid for this request")]
    KmsInvalidState,
    #[error("The specified KMS key does not exist")]
    KmsNotFound,
    #[error("{0}")]
    NotImplemented(String),
    #[error("We encountered an internal error. Please try again.")]
    InternalError,
}

/// S3 explains same-account IAM denials; other refusals stay the generic `Access Denied`.
impl From<Refusal> for S3Error {
    fn from(refusal: Refusal) -> Self {
        match refusal.denial {
            Some(denial) => S3Error::AccessDeniedExplained(denial.s3_message()),
            None => S3Error::AccessDenied,
        }
    }
}

impl S3Error {
    pub fn code(&self) -> &'static str {
        match self {
            S3Error::PermanentRedirect { .. } => "PermanentRedirect",
            S3Error::InvalidLocationConstraint => "InvalidLocationConstraint",
            S3Error::NoSuchMultiRegionAccessPoint => "NoSuchMultiRegionAccessPoint",
            S3Error::NoSuchAsyncRequest => "NoSuchAsyncRequest",
            S3Error::ClientTokenConflict => "ClientTokenConflict",
            S3Error::SlowDown => "SlowDown",
            S3Error::BucketHasAccessPointsAttached => "BucketHasAccessPointsAttached",
            S3Error::NoSuchBucket => "NoSuchBucket",
            S3Error::NoSuchBucketPolicy => "NoSuchBucketPolicy",
            S3Error::NoSuchCORSConfiguration => "NoSuchCORSConfiguration",
            S3Error::NoSuchPublicAccessBlockConfiguration => "NoSuchPublicAccessBlockConfiguration",
            S3Error::NoSuchTagSet => "NoSuchTagSet",
            S3Error::NoSuchLifecycleConfiguration => "NoSuchLifecycleConfiguration",
            S3Error::ReplicationConfigurationNotFoundError => {
                "ReplicationConfigurationNotFoundError"
            }
            S3Error::ObjectLockConfigurationNotFoundError => "ObjectLockConfigurationNotFoundError",
            S3Error::NoSuchWebsiteConfiguration => "NoSuchWebsiteConfiguration",
            S3Error::OwnershipControlsNotFoundError => "OwnershipControlsNotFoundError",
            S3Error::AccessControlListNotSupported => "AccessControlListNotSupported",
            S3Error::InvalidBucketAclWithObjectOwnership => "InvalidBucketAclWithObjectOwnership",
            S3Error::NoSuchKey | S3Error::NoSuchKeyDeleteMarker => "NoSuchKey",
            S3Error::DeleteMarkerVersion(_) => "MethodNotAllowed",
            S3Error::NoSuchUpload => "NoSuchUpload",
            S3Error::NoSuchPart => "NoSuchPart",
            S3Error::InvalidObjectState => "InvalidObjectState",
            S3Error::BucketAlreadyOwnedByYou => "BucketAlreadyOwnedByYou",
            S3Error::BucketAlreadyExists => "BucketAlreadyExists",
            S3Error::BucketNotEmpty => "BucketNotEmpty",
            S3Error::UnsupportedSignature => "UnsupportedSignature",
            S3Error::InvalidBucketName => "InvalidBucketName",
            S3Error::PreconditionFailed => "PreconditionFailed",
            S3Error::NotModified => "NotModified",
            S3Error::InvalidRange => "InvalidRange",
            S3Error::BadDigest => "BadDigest",
            S3Error::InvalidDigest => "InvalidDigest",
            S3Error::EntityTooLarge => "EntityTooLarge",
            S3Error::EntityTooSmall => "EntityTooSmall",
            S3Error::InvalidPart => "InvalidPart",
            S3Error::InvalidPartOrder => "InvalidPartOrder",
            S3Error::MethodNotAllowed => "MethodNotAllowed",
            S3Error::MalformedPolicy(_) => "MalformedPolicy",
            S3Error::InvalidArgument(_) => "InvalidArgument",
            S3Error::InvalidRequest(_) => "InvalidRequest",
            S3Error::InvalidRequestParameter(_) => "InvalidRequestParameter",
            S3Error::InvalidExpression(_) => "InvalidExpression",
            S3Error::UnsupportedSqlOperation(_) => "UnsupportedSqlOperation",
            S3Error::ExpressionTooLong => "ExpressionTooLong",
            S3Error::MaxOperatorsExceeded => "MaxOperatorsExceeded",
            S3Error::CsvParsingError(_) => "CSVParsingError",
            S3Error::JsonParsingError(_) => "JSONParsingError",
            S3Error::MalformedXML => "MalformedXML",
            S3Error::AuthorizationQueryParametersError => "AuthorizationQueryParametersError",
            S3Error::InvalidTag => "InvalidTag",
            S3Error::AccessForbidden => "AccessForbidden",
            S3Error::AccessDenied
            | S3Error::AccessDeniedExplained(_)
            | S3Error::LegacyKmsMigrationRequired => "AccessDenied",
            S3Error::KmsDisabled => "KMS.DisabledException",
            S3Error::KmsInvalidState => "KMS.KMSInvalidStateException",
            S3Error::KmsNotFound => "KMS.NotFoundException",
            S3Error::NotImplemented(_) => "NotImplemented",
            S3Error::InternalError => "InternalError",
        }
    }

    pub fn http_status(&self) -> u16 {
        match self {
            S3Error::PermanentRedirect { .. } => 301,
            S3Error::InvalidLocationConstraint => 400,
            S3Error::NoSuchMultiRegionAccessPoint => 404,
            S3Error::NoSuchAsyncRequest => 404,
            S3Error::ClientTokenConflict => 409,
            S3Error::SlowDown => 503,
            S3Error::BucketHasAccessPointsAttached => 400,
            S3Error::NoSuchBucket
            | S3Error::NoSuchKey
            | S3Error::NoSuchKeyDeleteMarker
            | S3Error::NoSuchUpload
            | S3Error::NoSuchPart
            | S3Error::NoSuchPublicAccessBlockConfiguration => 404,
            S3Error::NoSuchBucketPolicy
            | S3Error::NoSuchCORSConfiguration
            | S3Error::NoSuchTagSet
            | S3Error::NoSuchLifecycleConfiguration
            | S3Error::ReplicationConfigurationNotFoundError
            | S3Error::ObjectLockConfigurationNotFoundError
            | S3Error::NoSuchWebsiteConfiguration
            | S3Error::OwnershipControlsNotFoundError => 404,
            S3Error::BucketAlreadyOwnedByYou
            | S3Error::BucketAlreadyExists
            | S3Error::BucketNotEmpty => 409,
            S3Error::UnsupportedSignature
            | S3Error::InvalidBucketName
            | S3Error::AccessControlListNotSupported
            | S3Error::InvalidBucketAclWithObjectOwnership
            | S3Error::BadDigest
            | S3Error::InvalidDigest
            | S3Error::EntityTooLarge
            | S3Error::EntityTooSmall
            | S3Error::InvalidPart
            | S3Error::InvalidPartOrder
            | S3Error::MalformedPolicy(_)
            | S3Error::InvalidArgument(_)
            | S3Error::InvalidRequest(_)
            | S3Error::InvalidRequestParameter(_)
            | S3Error::InvalidExpression(_)
            | S3Error::UnsupportedSqlOperation(_)
            | S3Error::ExpressionTooLong
            | S3Error::MaxOperatorsExceeded
            | S3Error::CsvParsingError(_)
            | S3Error::JsonParsingError(_)
            | S3Error::MalformedXML
            | S3Error::AuthorizationQueryParametersError
            | S3Error::InvalidTag => 400,
            S3Error::KmsDisabled | S3Error::KmsInvalidState | S3Error::KmsNotFound => 400,
            S3Error::PreconditionFailed => 412,
            S3Error::NotModified => 304,
            S3Error::InvalidRange => 416,
            S3Error::MethodNotAllowed | S3Error::DeleteMarkerVersion(_) => 405,
            S3Error::InvalidObjectState
            | S3Error::AccessForbidden
            | S3Error::AccessDenied
            | S3Error::AccessDeniedExplained(_)
            | S3Error::LegacyKmsMigrationRequired => 403,
            S3Error::NotImplemented(_) => 501,
            S3Error::InternalError => 500,
        }
    }

    /// Render to an Axum response as the S3 XML error document. `resource` is the request
    /// path (`/bucket/key`). `304` is returned status-only. The `HostId` element mirrors the
    /// `x-amz-id-2` header, as real S3 does.
    pub fn into_response(self, resource: &str, request_id: &str) -> Response {
        let status = self.http_status();
        if status >= 400 {
            log_service_error("s3", None, request_id, self.code(), status);
        }
        let host_id = format!("lc2/{request_id}");
        if status == 304 {
            return Response::builder()
                .status(304)
                .header("x-amz-request-id", request_id)
                .header("x-amz-id-2", &host_id)
                .body(Body::empty())
                .expect("304 response is always valid");
        }
        let endpoint = match &self {
            Self::PermanentRedirect { endpoint } => {
                format!("<Endpoint>{}</Endpoint>", escape(endpoint))
            }
            _ => String::new(),
        };
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{}</Code><Message>{}</Message><Resource>{}</Resource><RequestId>{}</RequestId><HostId>{}</HostId>{endpoint}</Error>",
            self.code(),
            escape(&self.to_string()),
            escape(resource),
            escape(request_id),
            escape(&host_id),
        );
        let mut response = Response::builder()
            .status(status)
            .header("content-type", "application/xml")
            .header("x-amz-request-id", request_id)
            .header("x-amz-id-2", &host_id);
        if matches!(
            self,
            S3Error::NoSuchKeyDeleteMarker | S3Error::DeleteMarkerVersion(_)
        ) {
            response = response.header("x-amz-delete-marker", "true");
        }
        if let S3Error::DeleteMarkerVersion(version_id) = &self {
            response = response.header("x-amz-version-id", version_id);
        }
        response
            .body(Body::from(body))
            .expect("s3 error document is always valid")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses() {
        assert_eq!(S3Error::NoSuchBucket.http_status(), 404);
        assert_eq!(S3Error::BucketNotEmpty.http_status(), 409);
        assert_eq!(S3Error::PreconditionFailed.http_status(), 412);
        assert_eq!(S3Error::InvalidRange.http_status(), 416);
    }

    #[test]
    fn renders_xml_document() {
        let resp = S3Error::NoSuchKey.into_response("/b/k", "rid");
        assert_eq!(resp.status(), 404);
        assert_eq!(resp.headers().get("x-amz-request-id").unwrap(), "rid");
        assert_eq!(resp.headers().get("x-amz-id-2").unwrap(), "lc2/rid");
    }

    #[test]
    fn not_modified_has_no_body() {
        let resp = S3Error::NotModified.into_response("/b/k", "rid");
        assert_eq!(resp.status(), 304);
    }
}

# Supported platforms

[Installation](SETUP.md#installation) · [WSL 2](#wsl-2) · [Linux VM](#macos-and-windows-without-wsl)

LocallyCloud is developed on Arch Linux. The Linux packages cover the
distributions and architectures below.

## Support levels

| Level | Platform | Architectures | How to install |
| --- | --- | --- | --- |
| Tier 1 | Arch Linux (current) | x86_64 | Arch package (`pacman -U`) or build from source |
| Tier 2 | Debian 13 | amd64, arm64 | `.deb` with `apt` |
| Tier 2 | Ubuntu 24.04 LTS and 26.04 LTS | amd64, arm64 | `.deb` with `apt` |
| Tier 2 | Distributions based on the releases above (Linux Mint, Pop!_OS, elementary OS, …) | amd64, arm64 | `.deb` with `apt` |
| Tier 2 | Windows 10/11 with WSL 2 running one of the releases above | amd64, arm64 | `.deb` with `apt` inside WSL |
| Best effort | Arch Linux ARM | aarch64 | `makepkg` with `packaging/arch/PKGBUILD` |
| Best effort | Other Linux distributions with glibc 2.39 or later (Fedora, openSUSE Tumbleweed, …) | x86_64, aarch64 | [AppImage](SETUP.md#appimage-without-installation), build from source or [user-only installation](SETUP.md#user-only-installation-without-sudo) |
| Through a VM | macOS (Intel and Apple Silicon), Windows without WSL | — | [Linux VM with a forwarded port](#macos-and-windows-without-wsl) |
| Not supported | Native Windows or macOS, glibc older than 2.39 (Ubuntu 22.04, Debian 12), 32-bit systems | — | — |

CI builds the x86_64 Arch package and installs both Debian architectures on
Debian 13 and Ubuntu 24.04 and 26.04. The `.deb` and AppImage require glibc
2.39 or later. OCI also needs the runtime setup below.

## What each feature needs

See [host tools and runtime packs](SETUP.md#optional-runtime-dependencies) for each
workflow. The server starts without a compute backend; OCI execution requires a
systemd user session, user D-Bus and delegated cgroup v2 controls.

## WSL 2

Install a supported Ubuntu or Debian distribution in WSL 2 and the `.deb` with `apt`, as on any
other Tier 2 system. For OCI workloads, including RDS runtime packs, enable systemd
so that a user session and D-Bus exist. In the distribution, add to `/etc/wsl.conf`:

```ini
[boot]
systemd=true
```

Run `wsl --shutdown` from Windows and reopen the distribution. With WSL localhost
forwarding, Windows tools can reach the Linux server at `https://127.0.0.1:4566`
with the [LocallyCloud CA trusted by the client](SETUP.md#https-for-aws-clients).
See [WSL networking](https://learn.microsoft.com/windows/wsl/networking#accessing-linux-networking-apps-from-windows-localhost).

If `aws.localhost` does not resolve inside Ubuntu, use the
[IP endpoint and advertised URL settings](SETUP.md#https-for-aws-clients).

Keep an active WSL session for a long-running server. Both `nohup` and systemd
user services depend on the lifetime of the WSL instance. If the endpoint
disappears after closing the terminal, check `wsl --list --running` from Windows.
Restart LocallyCloud with the same state directory and master key to reopen its
persisted resources. See [systemd on WSL](https://learn.microsoft.com/windows/wsl/systemd).

## macOS and Windows without WSL

Run LocallyCloud in a Linux virtual machine and use it from the host:

1. Create a VM with a Tier 2 distribution, for example Ubuntu 24.04 or Debian 13. Use the arm64
   image on Apple Silicon and the amd64 image on Intel. Use a VM with loopback port forwarding, such as QEMU or UTM.
2. Install the `.deb` in the VM with `apt` and start `locallycloud` as a regular user.
3. Forward the VM's port 4566 to port 4566 on the host's loopback interface. With QEMU user
   networking:

   ```sh
   -nic user,hostfwd=tcp:127.0.0.1:4566-:4566
   ```

   UTM, VirtualBox, and Parallels offer the same setting as a port-forwarding rule. Inside the VM,
   start LocallyCloud with `LOCALLYCLOUD_HOST=0.0.0.0` so that it accepts the forwarded
   connection; the forward itself only listens on the host's loopback.
4. On the host, use `http://127.0.0.1:4566` as the endpoint, exactly as on Linux. The AWS CLI
   profile, SDKs, Terraform, and SAM need no other change, and the dashboard is at
   `http://127.0.0.1:4566/_locallycloud/ui`.

Prefer the loopback forward over connecting to the VM's network address. With a bridged or
host-only address, any machine that can reach that network can use the emulator with the
well-known `test` credentials. If you must use the VM's address anyway, restrict it with the VM's
firewall.

Presigned S3 URLs are signed by the client SDK for the endpoint the client uses, so they work
through the forward. Do not set `LOCALLYCLOUD_ENDPOINT_URL` (or `AWS_ENDPOINT_URL`) in the VM to
the host's address: that variable is the endpoint Lambda, ECS, and EC2 guests inside the VM use
to call back into the emulator, and the default already points to the VM itself.

Run x86_64 workloads, such as an x86_64 `provided.al2023` Lambda binary, in an amd64 VM on an
Intel host. Emulating amd64 on Apple Silicon works but is much slower.

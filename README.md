# Invent

Invent is a dead simple docker image scanner. It will try to scan one or more docker image that it can reach with docker pull and output information about installed packages, operating system and docker inspect information.

## Usage
```
  ./scanner.py --images debian:latest alpine:latest | jq .
```

The above command will download latest debian and alpine images from docker hub and scan them, and output the information in json format.

## Requirements
The scanner needs python 3.10 and docker installed.

## Host inventory client

The root cron job runs `client/invent.sh` with the configuration in
`/etc/default/invent-client`. The `sunet::invent::client` Puppet class
installs this job and the SSH and Hiera external facts. On AlmaLinux the
client uses RPM and OpenVox. Debian and Ubuntu use dpkg and Puppet. Each
upload to `/host/<fqdn>` contains the usual Facter fields, the
`running-kernel` object, `sshd_config`, Hiera keys beginning with `meta_`
under `hiera_meta`, and `packages[0]`, an array of name/version objects.
RPM versions include release and any nonzero epoch.

Docker hosts retain their `docker_ps` entries with image IDs. Podman hosts
report `podman_ps` entries with Podman's full container and image IDs and
an `Owner` field. Set the Puppet client's `podman_users` array to the
dedicated accounts whose rootless stores should be included. The client
also queries the root store. An empty store contributes no entries.

### Matching a running container to a Syft SBOM

Both `docker_ps` and `podman_ps` report these values for the image used by
the running container, even if its tag has since moved.

| Inventory field | Compare with |
| --- | --- |
| `ImageConfigDigest` | `source.metadata.imageID` in Syft JSON for the same platform image |
| `SyftManifestDigest` | `source.metadata.manifestDigest` for a Syft `docker:` or `podman:` scan. The same hex value appears in `source.id` and in the container package's SPDX SHA-256 checksum. |
| `ImageDigest` | Podman's stored digest for the image ID, or Docker's selected manifest descriptor when the engine supplies one |
| `RepoDigests` | Locally known repository references, including registry manifest or multi-platform index digests |

For example, run Syft against an image in the same Podman store as the
container. Use the immutable image ID from the inventory to avoid a tag race.
For a Docker image, use the `docker:` source and select the running platform
when the image includes more than one.

```sh
syft "podman:$image_id" -o syft-json=image.syft.json -o spdx-json=image.spdx.json
jq -r '.source.metadata | .imageID, .manifestDigest' image.syft.json
jq -r '.packages[] | select(.primaryPackagePurpose == "CONTAINER")
       | .checksums[] | select(.algorithm == "SHA256") | "sha256:" + .checksumValue' image.spdx.json
```

These comparisons were verified with Syft 1.57.2. It derives the
daemon-source manifest from the image export. A
`registry:` scan can return a different manifest SHA-256 for the same image
config. For such an SBOM, compare its manifest with `ImageDigest` and the
digest suffixes in `RepoDigests`. Some SBOM formats omit the manifest digest.

Invent streams one export per new image in each store and reuses the
calculated digests on later runs while the image identity matches. A Docker
container using a platform different from the default image inspection needs
temporary disk space for one image export. The hosts do not need Syft installed.

Run the job as root and inspect the most recent local report with:

```sh
/var/cache/invent/repo/client/invent.sh
jq '(.values // .) | {os: .os.name, packages: (.packages[0] | length),
     kernel: ."running-kernel", containers: [.podman_ps[]? | {Names, Image, Owner}]}' \
  /opt/invent/data/latest.json
```

For a local receiver, run the application in `receiver/` with Uvicorn bound
to loopback. Set `INVENT_DB_DIR`, `INVENT_HOST_DIR`, `INVENT_IMAGE_DIR`,
`INVENT_NETWORK_DIR` and `INVENT_ADMIN_PASSWORD` for that instance. The
receiver stores the latest uploaded host document as
`$INVENT_HOST_DIR/<fqdn>.json`. An empty export endpoint list keeps reports
on the client.

#!/usr/bin/env python3
"""Collect image identities for Docker and Podman inventory rows."""

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile


@contextmanager
def image_archive(args, seekable):
    with subprocess.Popen(args, stdout=subprocess.PIPE) as proc, proc.stdout as output:
        if seekable:
            # On older Docker APIs image inspect describes the default platform.
            # Read a foreign platform's config from the selected archive itself.
            with tempfile.TemporaryFile() as stream:
                shutil.copyfileobj(output, stream, 1024 * 1024)
                stream.seek(0)
                with tarfile.open(fileobj=stream, mode="r:") as archive:
                    yield archive
        else:
            with tarfile.open(fileobj=output, mode="r|", bufsize=1024 * 1024) as archive:
                yield archive
            # A streaming reader can stop before the archive's final padding.
            while output.read(1024 * 1024):
                pass
        if proc.wait():
            raise subprocess.CalledProcessError(proc.returncode, args)


def syft_digests(command, image_id, platform_args, diff_ids):
    """Match Syft's daemon-source manifest (stereoscope/pkg/image/docker/manifest.go).

    Docker archives identify their config by digest. The layer descriptors Syft
    builds use the ordered config diff IDs and the sizes of the archive members.
    Stream the native image. For a foreign platform, read the config from the
    same export since older Docker APIs inspect only the default platform.
    """
    sizes = {}
    entry = None
    save_options = ["--format", "docker-archive"] if command[-1] == "podman" else platform_args
    args = [*command, "image", "save", *save_options, image_id]
    with image_archive(args, seekable=diff_ids is None) as archive:
        for member in archive:
            name = str(PurePosixPath(member.name))
            sizes[name] = member.size
            if name == "manifest.json":
                if not member.isfile() or member.size > 16 * 1024 * 1024:
                    raise ValueError("invalid image archive manifest")
                entry, = json.load(archive.extractfile(member))
        if entry is None:
            raise ValueError("image archive contains no manifest.json")
        if diff_ids is None:
            member = archive.getmember(entry["Config"])
            if not member.isfile():
                raise ValueError("invalid image archive config")
            diff_ids = json.load(archive.extractfile(member))["rootfs"]["diff_ids"]

    config = PurePosixPath(entry["Config"])
    match = re.fullmatch(r"([0-9a-f]{64})(?:\.json)?", config.name)
    if not match:
        raise ValueError(f"image archive config is not content-addressed: {config}")
    config_hex = match.group(1)
    config_digest = f"sha256:{config_hex}"
    if command[-1] == "podman" and image_id not in (config_hex, config_digest):
        raise ValueError("archive config differs from the running container's image ID")
    layer_paths = entry["Layers"] or []
    if len(layer_paths) != len(diff_ids):
        raise ValueError("archive layer count differs from the image config")
    layers = [
        {"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
         "size": sizes[str(PurePosixPath(path))], "digest": diff_id}
        for path, diff_id in zip(layer_paths, diff_ids)
    ]
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": sizes[str(config)], "digest": config_digest},
        "layers": layers or None,
    }
    encoded = json.dumps(manifest, separators=(",", ":")).encode()
    return config_digest, "sha256:" + hashlib.sha256(encoded).hexdigest()


def collect(owner, previous, command):
    engine = command[-1]

    def query(*args):
        return subprocess.check_output([*command, *args])

    # The previous successfully published fact is root-owned. Scope reuse to
    # this store and manifest; tags may have moved between inventory runs.
    cached = {}
    try:
        prior_rows = json.loads(previous.read_bytes()).get(engine + "_ps") or []
    except (FileNotFoundError, ValueError):
        prior_rows = []
    for row in prior_rows:
        if row.get("Owner", "root") == owner and row.get("SyftManifestDigest"):
            cached[row["ImageId"], row["ImageDigest"]] = (
                row["ImageConfigDigest"], row["SyftManifestDigest"])

    if engine == "podman":
        rows = json.loads(query("ps", "--no-trunc", "--format", "json"))
    else:
        rows = [json.loads(line) for line in query("ps", "--format", "{{json .}}").splitlines()]

    images = {}
    for row in rows:
        platform_args = []
        descriptor = {}
        if engine == "podman":
            image_id = row["ImageID"]
            row["Owner"] = owner
            row["ImageId"] = image_id if image_id.startswith("sha256:") else f"sha256:{image_id}"
        else:
            container, = json.loads(query("container", "inspect", row["ID"]))
            image_id = row["ImageId"] = container["Image"]
            descriptor = container.get("ImageManifestDescriptor") or {}
            platform = descriptor.get("platform") or {}
            if platform.get("os") and platform.get("architecture"):
                parts = [platform["os"], platform["architecture"]]
                if platform.get("variant"):
                    parts.append(platform["variant"])
                platform_args = ["--platform", "/".join(parts)]

        key = (image_id, tuple(platform_args), descriptor.get("digest"))
        if key not in images:
            # Query the immutable image used by this container, never its tag.
            image, = json.loads(query("image", "inspect", image_id))
            digest = image.get("Digest") if engine == "podman" else descriptor.get("digest")
            cache_key = (row["ImageId"], digest)
            if cache_key not in cached:
                diff_ids = image["RootFS"].get("Layers") or []
                if platform_args:
                    inspected = [image["Os"], image["Architecture"]]
                    if image.get("Variant"):
                        inspected.append(image["Variant"])
                    if "/".join(inspected) != platform_args[-1]:
                        diff_ids = None
                cached[cache_key] = syft_digests(command, image_id, platform_args, diff_ids)
            config, syft_manifest = cached[cache_key]
            images[key] = {"ImageConfigDigest": config, "SyftManifestDigest": syft_manifest,
                           "ImageDigest": digest, "RepoDigests": image.get("RepoDigests") or []}
        row.update(images[key])
    return rows


if __name__ == "__main__":
    json.dump(collect(sys.argv[1], Path(sys.argv[2]), sys.argv[3:]), sys.stdout)
    print()

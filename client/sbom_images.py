#!/usr/bin/env python3
"""Collect image identities for Docker and Podman inventory rows."""

import argparse
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile


def read_manifest(archive, diff_ids):
    sizes = {}
    entry = None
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
    return entry, sizes, diff_ids


def exported_manifest(args, diff_ids):
    with subprocess.Popen(args, stdout=subprocess.PIPE) as proc, proc.stdout as output:
        if diff_ids is None:
            # Older Docker APIs inspect the default platform. Read a foreign
            # platform's config from the selected image export instead.
            with tempfile.TemporaryFile() as stream:
                shutil.copyfileobj(output, stream, 1024 * 1024)
                stream.seek(0)
                with tarfile.open(fileobj=stream, mode="r:") as archive:
                    result = read_manifest(archive, diff_ids)
        else:
            with tarfile.open(fileobj=output, mode="r|", bufsize=1024 * 1024) as archive:
                result = read_manifest(archive, diff_ids)
            # The tar reader stops at the end marker. Drain trailing padding
            # before waiting for the exporter. On error the pipe closes first.
            with open(os.devnull, "wb") as discard:
                shutil.copyfileobj(output, discard, 1024 * 1024)
        if proc.wait():
            raise subprocess.CalledProcessError(proc.returncode, args)
    return result


def syft_digests(engine, image_id, platform, diff_ids):
    """Match Syft's daemon-source manifest (stereoscope/pkg/image/docker/manifest.go).

    Docker archives identify their config by digest. Syft uses the ordered
    config diff IDs and the sizes of the archive members for layer descriptors.
    """
    if engine == "podman":
        args = ["podman", "image", "save", "--format", "docker-archive"]
    else:
        args = ["docker", "image", "save"]
        if platform:
            args.append("--platform=" + platform)
    entry, sizes, diff_ids = exported_manifest([*args, "--", image_id], diff_ids)

    config = PurePosixPath(entry["Config"])
    match = re.fullmatch(r"([0-9a-f]{64})(?:\.json)?", config.name)
    if not match:
        raise ValueError(f"image archive config is not content-addressed: {config}")
    config_hex = match.group(1)
    config_digest = f"sha256:{config_hex}"
    if engine == "podman" and image_id not in (config_hex, config_digest):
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


def platform_name(os_name, architecture, variant):
    if not os_name or not architecture:
        return None
    parts = [os_name, architecture]
    if variant:
        parts.append(variant)
    return "/".join(parts)


def container_images(engine):
    if engine == "podman":
        listing = subprocess.check_output(["podman", "ps", "--no-trunc", "--format", "json"])
        for row in json.loads(listing):
            image_id = row["ImageID"]
            row["ImageId"] = image_id if image_id.startswith("sha256:") else f"sha256:{image_id}"
            yield row, image_id, None, None
        return

    listing = subprocess.check_output(["docker", "ps", "--format", "{{json .}}"])
    for line in listing.splitlines():
        row = json.loads(line)
        inspection = subprocess.check_output(["docker", "container", "inspect", "--", row["ID"]])
        container, = json.loads(inspection)
        row["ImageId"] = container["Image"]
        descriptor = container.get("ImageManifestDescriptor") or {}
        platform = descriptor.get("platform") or {}
        selected_platform = platform_name(
            platform.get("os"), platform.get("architecture"), platform.get("variant"))
        yield row, row["ImageId"], descriptor.get("digest"), selected_platform


def collect(engine, prior_rows):
    # The caller supplies only the previous digests for this store.
    cached = {
        (row["ImageId"], row["ImageDigest"]): (row["ImageConfigDigest"], row["SyftManifestDigest"])
        for row in prior_rows
    }
    executable = "podman" if engine == "podman" else "docker"
    images = {}
    rows = []
    for row, image_id, descriptor_digest, platform in container_images(engine):
        key = (image_id, descriptor_digest, platform)
        if key not in images:
            inspection = subprocess.check_output([executable, "image", "inspect", "--", image_id])
            image, = json.loads(inspection)
            digest = image.get("Digest") if engine == "podman" else descriptor_digest
            cache_key = (row["ImageId"], digest)
            if cache_key not in cached:
                diff_ids = image["RootFS"].get("Layers") or []
                native = platform_name(image.get("Os"), image.get("Architecture"), image.get("Variant"))
                if platform and platform != native:
                    diff_ids = None
                cached[cache_key] = syft_digests(engine, image_id, platform, diff_ids)
            config, syft_manifest = cached[cache_key]
            images[key] = {"ImageConfigDigest": config, "SyftManifestDigest": syft_manifest,
                           "ImageDigest": digest, "RepoDigests": image.get("RepoDigests") or []}
        row.update(images[key])
        rows.append(row)
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", choices=("docker", "podman"))
    options = parser.parse_args()
    with os.fdopen(3) as cache:
        prior_rows = json.load(cache)
    json.dump(collect(options.engine, prior_rows), sys.stdout)
    print()

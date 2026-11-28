"""
Container base image: read from trivy labels or flags, checked with the backend rules, sent with
the stateful SBOM upload only (ASPMAIN-9160).
"""

import argparse
import json
import sys

import pytest

import sbom_sca_single_repo_to_phoenix as cli
from cyclonedx_sbom import base_image_from_sbom
from phoenix_client import build_artefact_fields, normalise_base_image

DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64
NAME_LABEL = "aquasecurity:trivy:Labels:org.opencontainers.image.base.name"
DIGEST_LABEL = "aquasecurity:trivy:Labels:org.opencontainers.image.base.digest"
IMAGE_DIGEST = "sha256:" + "c" * 64


def sbom(name=None, digest=None):
    props = []
    if name is not None:
        props.append({"name": NAME_LABEL, "value": name})
    if digest is not None:
        props.append({"name": DIGEST_LABEL, "value": digest})
    return {
        "bomFormat": "CycloneDX",
        "metadata": {
            "component": {
                "name": "registry.example.com/team/app:1.0",
                "purl": f"pkg:oci/app@{IMAGE_DIGEST}?repository_url=registry.example.com/team/app",
                "properties": props,
            }
        },
        "components": [],
        "vulnerabilities": [],
    }


class TestBaseImageFromSbom:
    def test_reads_both_trivy_labels(self):
        fields, warning = base_image_from_sbom(sbom("registry.example.com/team/base:1.4", DIGEST))
        assert warning is None
        assert fields == {
            "baseImageName": "registry.example.com/team/base:1.4",
            "baseImageDigest": DIGEST,
        }

    def test_upper_case_label_digest_is_lowercased(self):
        fields, warning = base_image_from_sbom(sbom("team/base:1", DIGEST.upper().replace("SHA256", "sha256")))
        assert warning is None
        assert fields["baseImageDigest"] == DIGEST

    def test_label_name_with_a_matching_digest_is_stripped(self):
        fields, warning = base_image_from_sbom(sbom(f"team/base@{DIGEST.upper().replace('SHA256', 'sha256')}", DIGEST))
        assert warning is None
        assert fields == {"baseImageName": "team/base", "baseImageDigest": DIGEST}

    def test_only_the_name_label_gives_a_warning_and_no_fields(self):
        fields, warning = base_image_from_sbom(sbom("team/base:1", None))
        assert fields == {}
        assert "must be sent together" in warning

    def test_malformed_digest_label_gives_a_warning_and_no_fields(self):
        fields, warning = base_image_from_sbom(sbom("team/base:1", "sha256:nothex"))
        assert fields == {}
        assert "baseImageDigest must match sha256:<64 hex chars>" in warning

    def test_label_name_over_512_chars_gives_a_warning_and_no_fields(self):
        fields, warning = base_image_from_sbom(sbom("a" * 513, DIGEST))
        assert fields == {}
        assert "baseImageName must be at most 512 characters" in warning

    def test_label_name_with_a_different_digest_gives_a_warning_and_no_fields(self):
        fields, warning = base_image_from_sbom(sbom(f"team/base@{OTHER_DIGEST}", DIGEST))
        assert fields == {}
        assert "baseImageName digest does not match baseImageDigest" in warning

    def test_label_name_with_a_space_gives_a_warning_and_no_fields(self):
        fields, warning = base_image_from_sbom(sbom("team/base 1", DIGEST))
        assert fields == {}
        assert "baseImageName must be an image reference" in warning

    def test_no_labels_gives_no_fields_and_no_warning(self):
        assert base_image_from_sbom(sbom()) == ({}, None)

    def test_blank_labels_count_as_absent(self):
        assert base_image_from_sbom(sbom("  ", "")) == ({}, None)


class TestNormaliseBaseImage:
    def test_both_blank_is_absent(self):
        assert normalise_base_image(None, "  ") == (None, None)

    def test_name_is_trimmed(self):
        fields, err = normalise_base_image("  team/base:1 ", DIGEST)
        assert err is None and fields["baseImageName"] == "team/base:1"


class TestBuildArtefactFields:
    def test_sends_base_image_name_and_digest_for_container(self):
        fields = build_artefact_fields(
            artefact_type="CONTAINER",
            container_name="app",
            base_image_name="team/base:1",
            base_image_digest=DIGEST,
        )
        assert fields["baseImageName"] == "team/base:1"
        assert fields["baseImageDigest"] == DIGEST

    def test_omits_base_unless_both_are_set(self):
        fields = build_artefact_fields(
            artefact_type="CONTAINER", container_name="app", base_image_name="team/base:1"
        )
        assert "baseImageName" not in fields and "baseImageDigest" not in fields

    def test_refuses_base_for_build_file(self):
        with pytest.raises(ValueError, match="base image fields require artefact_type CONTAINER"):
            build_artefact_fields(
                artefact_type="BUILD_FILE", base_image_name="team/base:1", base_image_digest=DIGEST
            )


def write_sbom(tmp_path, **kw):
    path = tmp_path / "bom.json"
    path.write_text(json.dumps(sbom(**kw)))
    return str(path)


def run_main(monkeypatch, tmp_path, argv, **sbom_kw):
    full = [
        "prog",
        "--sbom-file", write_sbom(tmp_path, **sbom_kw),
        "--repo", "org/app", "--file-path", "Dockerfile", "--branch", "main",
        "--method", "sbom",
        "--dry-run",
        "--config", str(tmp_path / "missing.ini"),
    ] + argv
    monkeypatch.setattr(sys, "argv", full)
    return cli.main()


class TestResolve:
    def args(self, **kw):
        base = dict(
            artefact_type="CONTAINER", build_file=None, container_name=None, container_version=None,
            container_digest=None, registry=None, file_path=None,
            base_image_name=None, base_image_digest=None,
        )
        base.update(kw)
        return argparse.Namespace(**base)

    def test_flags_win_over_labels(self):
        args = self.args(base_image_name="flag/base:2", base_image_digest=DIGEST)
        fields, source = cli.resolve_artefact_fields(args, sbom("label/base:1", OTHER_DIGEST))
        assert fields["baseImageName"] == "flag/base:2"
        assert fields["baseImageDigest"] == DIGEST
        assert source == "flags"

    def test_labels_are_not_read_on_the_translate_route(self):
        fields, source = cli.resolve_artefact_fields(
            self.args(), sbom("label/base:1", DIGEST), read_base=False
        )
        assert "baseImageName" not in fields and "baseImageDigest" not in fields
        assert source == "none"

    def test_labels_are_not_read_without_artefact_type(self):
        fields, source = cli.resolve_artefact_fields(
            self.args(artefact_type=None), sbom("label/base:1", DIGEST)
        )
        assert fields == {}
        assert source == "no-artefact-type"

    def test_labels_are_read_for_container(self, capsys):
        fields, source = cli.resolve_artefact_fields(self.args(), sbom("label/base:1", DIGEST))
        assert source == "labels" and fields["baseImageDigest"] == DIGEST

    def test_bad_label_warns_on_stderr_and_sends_nothing(self, capsys):
        fields, source = cli.resolve_artefact_fields(self.args(), sbom("label/base 1", DIGEST))
        err = capsys.readouterr().err
        assert "baseImageName" not in fields and source == "none"
        assert "Warning: baseImageName must be an image reference; uploading without a base image" in err


class TestMainExitCodes:
    def test_name_without_digest_exits_1(self, monkeypatch, tmp_path, capsys):
        rc = run_main(monkeypatch, tmp_path, ["--artefact-type", "CONTAINER", "--base-image-name", "team/base:1"])
        err = capsys.readouterr().err
        assert rc == 1
        assert "--base-image-name and --base-image-digest must be given together" in err

    def test_digest_without_name_exits_1(self, monkeypatch, tmp_path, capsys):
        rc = run_main(monkeypatch, tmp_path, ["--artefact-type", "CONTAINER", "--base-image-digest", DIGEST])
        err = capsys.readouterr().err
        assert rc == 1
        assert "--base-image-name and --base-image-digest must be given together" in err

    def test_base_flags_with_build_file_exit_1(self, monkeypatch, tmp_path, capsys):
        rc = run_main(
            monkeypatch, tmp_path,
            ["--artefact-type", "BUILD_FILE", "--base-image-name", "team/base:1", "--base-image-digest", DIGEST],
        )
        assert rc == 1
        assert "need --artefact-type CONTAINER" in capsys.readouterr().err

    def test_base_flags_without_artefact_type_exit_1(self, monkeypatch, tmp_path, capsys):
        rc = run_main(
            monkeypatch, tmp_path, ["--base-image-name", "team/base:1", "--base-image-digest", DIGEST]
        )
        assert rc == 1
        assert "need --artefact-type CONTAINER" in capsys.readouterr().err

    def test_bad_flag_digest_exits_1(self, monkeypatch, tmp_path, capsys):
        rc = run_main(
            monkeypatch, tmp_path,
            ["--artefact-type", "CONTAINER", "--base-image-name", "team/base:1", "--base-image-digest", "sha256:zz"],
        )
        err = capsys.readouterr().err
        assert rc == 1
        assert "--base-image-name/--base-image-digest: baseImageDigest must match sha256:<64 hex chars>" in err

    def test_base_flags_with_scan_type_exit_1(self, monkeypatch, tmp_path, capsys):
        rc = run_main(
            monkeypatch, tmp_path,
            ["--artefact-type", "CONTAINER", "--scan-type", "Trivy Scan",
             "--base-image-name", "team/base:1", "--base-image-digest", DIGEST],
        )
        assert rc == 1
        assert "need the stateful sbom upload" in capsys.readouterr().err

    def test_base_flags_with_scan_type_only_in_config_exit_1(self, monkeypatch, tmp_path, capsys):
        ini = tmp_path / "cfg.ini"
        ini.write_text("[phoenix]\nscan_type = Trivy Scan\n")
        full = [
            "prog", "--sbom-file", write_sbom(tmp_path), "--repo", "org/app", "--file-path", "Dockerfile", "--branch", "main", "--method", "sbom",
            "--dry-run", "--config", str(ini), "--artefact-type", "CONTAINER",
            "--base-image-name", "team/base:1", "--base-image-digest", DIGEST,
        ]
        monkeypatch.setattr(sys, "argv", full)
        rc = cli.main()
        err = capsys.readouterr().err
        assert rc == 1
        assert "scan_type in config.ini" in err

    def test_base_flags_with_vulnerability_method_exit_1(self, monkeypatch, tmp_path, capsys):
        full = [
            "prog", "--sbom-file", write_sbom(tmp_path), "--repo", "org/app", "--file-path", "Dockerfile", "--branch", "main", "--method", "vulnerability",
            "--dry-run", "--config", str(tmp_path / "missing.ini"),
            "--base-image-name", "team/base:1", "--base-image-digest", DIGEST,
        ]
        monkeypatch.setattr(sys, "argv", full)
        rc = cli.main()
        err = capsys.readouterr().err
        assert rc == 1
        assert "--base-image-name and --base-image-digest apply only to --method sbom" in err


class TestDryRunOutput:
    def test_prints_base_fields_and_their_source(self, monkeypatch, tmp_path, capsys):
        rc = run_main(
            monkeypatch, tmp_path, ["--artefact-type", "CONTAINER"],
            name="registry.example.com/team/base:1.4", digest=DIGEST,
        )
        out = capsys.readouterr().out
        assert rc == 0
        artefact_line = [l for l in out.splitlines() if l.startswith("Artefact:")][0]
        assert "baseImageDigest=sha256:" in artefact_line
        assert "Base image source: labels" in out

    def test_labels_are_not_read_without_artefact_type(self, monkeypatch, tmp_path, capsys):
        rc = run_main(monkeypatch, tmp_path, [], name="team/base:1", digest=DIGEST)
        out = capsys.readouterr().out
        assert rc == 0
        assert "baseImage" not in out.replace("Base image source", "")
        assert "Base image source: none (no --artefact-type)" in out


# ---------------------------------------------------------------------------------------------
# Audit fixes: what actually reaches the wire, the backend's @sha256: rule, and negative cases.
# ---------------------------------------------------------------------------------------------


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.text = json.dumps(self._payload)

    def json(self):
        return self._payload


@pytest.fixture
def wire(monkeypatch):
    """Patch requests.Session.get/post; record every POST. No network is ever touched."""
    posts = []

    def fake_get(self, url, **kwargs):
        return FakeResponse(200, {"token": "t0ken"})

    def fake_post(self, url, **kwargs):
        posts.append({"url": url, **kwargs})
        return FakeResponse(200, {"id": "req-1", "status": "QUEUED"})

    monkeypatch.setattr("requests.Session.get", fake_get)
    monkeypatch.setattr("requests.Session.post", fake_post)
    monkeypatch.setenv("PHOENIX_CLIENT_ID", "id")
    monkeypatch.setenv("PHOENIX_CLIENT_SECRET", "secret-never-printed")
    monkeypatch.setenv("PHOENIX_API_BASE_URL", "https://api.example.invalid")
    return posts


def run_live(monkeypatch, tmp_path, argv, bom=None, **sbom_kw):
    """Like run_main but without --dry-run, so the upload really goes through the patched session."""
    path = tmp_path / "bom.json"
    path.write_text(json.dumps(bom if bom is not None else sbom(**sbom_kw)))
    full = [
        "prog", "--sbom-file", str(path),
        "--repo", "org/app", "--file-path", "Dockerfile", "--branch", "main",
        "--method", "sbom",
        "--config", str(tmp_path / "missing.ini"),
    ] + argv
    monkeypatch.setattr(sys, "argv", full)
    return cli.main()


BASE_KEYS = ("baseImageName", "baseImageDigest")


def upper_prefix(digest):
    """Upper-case hex but keep the lower-case sha256: prefix."""
    return "sha256:" + digest[len("sha256:"):].upper()


class TestBaseImageOnTheWire:
    def test_flags_reach_the_post_body_normalised(self, monkeypatch, tmp_path, wire, capsys):
        rc = run_live(
            monkeypatch, tmp_path,
            ["--artefact-type", "CONTAINER",
             "--base-image-name", f"  team/base:1@{upper_prefix(DIGEST)} ",
             "--base-image-digest", f"  {upper_prefix(DIGEST)}  "],
        )
        assert rc == 0
        assert capsys.readouterr().out.count("Base image source: flags") == 1
        (post,) = wire
        assert post["url"].endswith("/v1/import/sboms")
        assert post["data"]["artefactType"] == "CONTAINER"
        assert post["data"]["baseImageName"] == "team/base:1"
        assert post["data"]["baseImageDigest"] == DIGEST

    def test_labels_reach_the_post_body(self, monkeypatch, tmp_path, wire, capsys):
        rc = run_live(
            monkeypatch, tmp_path, ["--artefact-type", "CONTAINER"],
            name="  registry.example.com/team/base:1.4 ", digest=upper_prefix(DIGEST),
        )
        assert rc == 0
        assert "Base image source: labels" in capsys.readouterr().out
        (post,) = wire
        assert post["data"]["baseImageName"] == "registry.example.com/team/base:1.4"
        assert post["data"]["baseImageDigest"] == DIGEST

    def test_label_name_with_matching_suffix_is_stripped_on_the_wire(self, monkeypatch, tmp_path, wire):
        rc = run_live(
            monkeypatch, tmp_path, ["--artefact-type", "CONTAINER"],
            name=f"team/base@{DIGEST}", digest=DIGEST,
        )
        assert rc == 0
        assert wire[0]["data"]["baseImageName"] == "team/base"

    def test_registry_port_in_the_name_survives(self, monkeypatch, tmp_path, wire):
        rc = run_live(
            monkeypatch, tmp_path,
            ["--artefact-type", "CONTAINER", "--base-image-name", "reg:5000/x", "--base-image-digest", DIGEST],
        )
        assert rc == 0
        assert wire[0]["data"]["baseImageName"] == "reg:5000/x"

    def test_no_base_keys_for_a_container_without_labels_or_flags(self, monkeypatch, tmp_path, wire):
        rc = run_live(monkeypatch, tmp_path, ["--artefact-type", "CONTAINER"])
        assert rc == 0
        assert not any(k in wire[0]["data"] for k in BASE_KEYS)

    def test_build_file_upload_sends_no_base_keys_and_reads_no_labels(self, monkeypatch, tmp_path, wire, capsys):
        calls = []
        real = cli.base_image_from_sbom
        monkeypatch.setattr(cli, "base_image_from_sbom", lambda s: calls.append(1) or real(s))
        rc = run_live(
            monkeypatch, tmp_path, ["--artefact-type", "BUILD_FILE"],
            name="team/base:1", digest=DIGEST,
        )
        assert rc == 0
        assert calls == []
        assert "Base image source: none" in capsys.readouterr().out
        (post,) = wire
        assert post["data"]["artefactType"] == "BUILD_FILE"
        assert not any(k in post["data"] for k in BASE_KEYS)

    def test_translate_route_sends_no_base_keys_even_with_labels(self, monkeypatch, tmp_path, wire):
        rc = run_live(
            monkeypatch, tmp_path,
            ["--artefact-type", "CONTAINER", "--scan-type", "CycloneDX Scan"],
            name="team/base:1", digest=DIGEST,
        )
        assert rc == 0
        (post,) = wire
        assert post["url"].endswith("/assets/file/translate")
        assert post["data"]["artefactType"] == "CONTAINER"
        assert not any(k in post["data"] for k in BASE_KEYS)

    def test_no_artefact_type_sends_no_base_keys(self, monkeypatch, tmp_path, wire):
        rc = run_live(monkeypatch, tmp_path, [], name="team/base:1", digest=DIGEST)
        assert rc == 0
        assert not any(k in wire[0]["data"] for k in BASE_KEYS)
        assert "artefactType" not in wire[0]["data"]

    def test_a_failing_flag_makes_no_http_call_at_all(self, monkeypatch, tmp_path, wire):
        rc = run_live(
            monkeypatch, tmp_path,
            ["--artefact-type", "CONTAINER", "--base-image-name", "team/base:1", "--base-image-digest", "sha256:zz"],
        )
        assert rc == 1
        assert wire == []


class TestBackendSha256SegmentRule:
    """The backend rejects EVERY @sha256: segment after the first @ that is not the digest."""

    MISMATCH = "baseImageName digest does not match baseImageDigest"
    BAD_NAMES = [
        "base@sha256:" + "a" * 63,                  # 63 hex, alone
        f"base@{OTHER_DIGEST}@{DIGEST}",            # a different digest before the right one
        f"x@{DIGEST}/y",                            # the right digest followed by more path
        f"base@{OTHER_DIGEST}",                     # trailing but different
        f"base@{DIGEST}@{DIGEST}x",                 # malformed second segment
    ]

    @pytest.mark.parametrize("name", BAD_NAMES)
    def test_normalise_rejects(self, name):
        fields, err = normalise_base_image(name, DIGEST)
        assert fields is None
        assert self.MISMATCH in err

    @pytest.mark.parametrize("name", [f"base@{DIGEST}", f"base@{upper_prefix(DIGEST)}"])
    def test_normalise_accepts_a_matching_trailing_suffix(self, name):
        fields, err = normalise_base_image(name, DIGEST)
        assert err is None
        assert fields == {"baseImageName": "base", "baseImageDigest": DIGEST}

    def test_non_sha256_at_segments_are_not_digest_segments(self):
        fields, err = normalise_base_image("base@tag", DIGEST)
        assert err is None and fields["baseImageName"] == "base@tag"

    @pytest.mark.parametrize("name", BAD_NAMES[:3])
    def test_flag_path_exits_1_with_the_backend_message(self, monkeypatch, tmp_path, capsys, name):
        rc = run_main(
            monkeypatch, tmp_path,
            ["--artefact-type", "CONTAINER", "--base-image-name", name, "--base-image-digest", DIGEST],
        )
        assert rc == 1
        assert f"--base-image-name/--base-image-digest: {self.MISMATCH}" in capsys.readouterr().err

    @pytest.mark.parametrize("name", BAD_NAMES[:3])
    def test_label_path_warns_and_uploads_without_a_base(self, monkeypatch, tmp_path, wire, capsys, name):
        rc = run_live(monkeypatch, tmp_path, ["--artefact-type", "CONTAINER"], name=name, digest=DIGEST)
        captured = capsys.readouterr()
        assert rc == 0
        assert f"Warning: {self.MISMATCH}; uploading without a base image" in captured.err
        (post,) = wire
        assert not any(k in post["data"] for k in BASE_KEYS)


def labelled_component(name, digest):
    return {
        "name": "other",
        "properties": [{"name": NAME_LABEL, "value": name}, {"name": DIGEST_LABEL, "value": digest}],
    }


class TestLabelReadingEdgeCases:
    def test_only_metadata_component_labels_count_not_other_components(self):
        bom = sbom()
        bom["components"] = [labelled_component("ignored/base:9", OTHER_DIGEST)]
        assert base_image_from_sbom(bom) == ({}, None)

    def test_metadata_component_labels_win_when_other_components_also_carry_them(self):
        bom = sbom("team/base:1", DIGEST)
        bom["components"] = [labelled_component("ignored/base:9", OTHER_DIGEST)]
        fields, warning = base_image_from_sbom(bom)
        assert warning is None and fields["baseImageName"] == "team/base:1"

    def test_labels_on_a_bom_without_metadata_component_give_nothing(self):
        bom = {"bomFormat": "CycloneDX", "metadata": {}, "components": [labelled_component("team/base:1", DIGEST)]}
        assert base_image_from_sbom(bom) == ({}, None)
        assert base_image_from_sbom({"bomFormat": "CycloneDX"}) == ({}, None)

    def test_syft_style_labels_give_no_base_current_behaviour_is_pinned(self):
        """Pins today's behaviour: only Trivy's property names are read, Syft's are not."""
        bom = sbom()
        bom["metadata"]["component"]["properties"] = [
            {"name": "syft:image:labels:org.opencontainers.image.base.name", "value": "team/base:1"},
            {"name": "syft:image:labels:org.opencontainers.image.base.digest", "value": DIGEST},
        ]
        assert base_image_from_sbom(bom) == ({}, None)

    def test_non_dict_property_entries_are_skipped(self):
        bom = sbom("team/base:1", DIGEST)
        bom["metadata"]["component"]["properties"] += ["junk", 7, None, ["a"]]
        fields, warning = base_image_from_sbom(bom)
        assert warning is None
        assert fields == {"baseImageName": "team/base:1", "baseImageDigest": DIGEST}

    def test_only_non_dict_properties_give_nothing(self):
        bom = sbom()
        bom["metadata"]["component"]["properties"] = ["junk", None]
        assert base_image_from_sbom(bom) == ({}, None)


class TestFlagHappyPathThroughMain:
    def test_dry_run_prints_flags_source(self, monkeypatch, tmp_path, capsys):
        rc = run_main(
            monkeypatch, tmp_path,
            ["--artefact-type", "CONTAINER", "--base-image-name", "team/base:1", "--base-image-digest", DIGEST],
        )
        out = capsys.readouterr().out
        assert rc == 0
        assert "Base image source: flags" in out
        assert f"baseImageDigest={DIGEST}" in out

    def test_upper_case_and_padded_flag_digest_is_lowercased_and_trimmed(self, monkeypatch, tmp_path, capsys):
        padded = "  " + upper_prefix(DIGEST) + "\t"
        rc = run_main(
            monkeypatch, tmp_path,
            ["--artefact-type", "CONTAINER", "--base-image-name", " team/base:1 ", "--base-image-digest", padded],
        )
        out = capsys.readouterr().out
        assert rc == 0
        assert f"baseImageDigest={DIGEST}" in out
        assert "baseImageName=team/base:1," in out

    def test_registry_port_name_through_main(self, monkeypatch, tmp_path, capsys):
        rc = run_main(
            monkeypatch, tmp_path,
            ["--artefact-type", "CONTAINER", "--base-image-name", "reg:5000/x", "--base-image-digest", DIGEST],
        )
        assert rc == 0
        assert "baseImageName=reg:5000/x" in capsys.readouterr().out

    def test_build_file_with_base_labels_reads_nothing_and_exits_0(self, monkeypatch, tmp_path, capsys):
        calls = []
        real = cli.base_image_from_sbom
        monkeypatch.setattr(cli, "base_image_from_sbom", lambda s: calls.append(1) or real(s))
        rc = run_main(
            monkeypatch, tmp_path, ["--artefact-type", "BUILD_FILE"], name="team/base:1", digest=DIGEST
        )
        out = capsys.readouterr().out
        assert rc == 0
        assert calls == []
        assert "baseImage" not in out.replace("Base image source", "")
        assert "Base image source: none" in out

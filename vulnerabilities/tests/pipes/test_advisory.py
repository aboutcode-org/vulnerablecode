#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

from datetime import datetime

import pytest
from django.core.exceptions import ValidationError
from django.test import TestCase
from django.utils import timezone
from packageurl import PackageURL
from univers.version_range import VersionRange

from vulnerabilities import models
from vulnerabilities.importer import AdvisoryData
from vulnerabilities.importer import AdvisoryDataV2
from vulnerabilities.importer import AdvisoryStatus
from vulnerabilities.importer import AffectedPackage
from vulnerabilities.importer import AffectedPackageV2
from vulnerabilities.importer import PackageCommitPatchData
from vulnerabilities.importer import Reference
from vulnerabilities.importer import ReferenceV2
from vulnerabilities.models import AdvisoryAlias
from vulnerabilities.models import AdvisoryReference
from vulnerabilities.models import AdvisorySeverity
from vulnerabilities.models import AdvisoryV2
from vulnerabilities.models import AdvisoryWeakness
from vulnerabilities.models import PackageCommitPatch
from vulnerabilities.models import PackageV2
from vulnerabilities.pipelines.v2_improvers.mark_unfurl_version_range import (
    MarkUnfurlVersionRangePipeline,
)
from vulnerabilities.pipes.advisory import get_or_create_advisory_aliases
from vulnerabilities.pipes.advisory import get_or_create_advisory_package_commit_patches
from vulnerabilities.pipes.advisory import get_or_create_advisory_references
from vulnerabilities.pipes.advisory import get_or_create_advisory_severities
from vulnerabilities.pipes.advisory import get_or_create_advisory_weaknesses
from vulnerabilities.pipes.advisory import get_or_create_aliases
from vulnerabilities.pipes.advisory import import_advisory
from vulnerabilities.pipes.advisory import insert_advisory_v2
from vulnerabilities.tests.pipelines import TestLogger
from vulnerabilities.utils import compute_content_id


class TestPipeAdvisory(TestCase):
    def setUp(self):
        self.advisory_data1 = AdvisoryData(
            summary="vulnerability description here",
            affected_packages=[
                AffectedPackage(
                    package=PackageURL(type="pypi", name="dummy"),
                    affected_version_range=VersionRange.from_string("vers:pypi/>=1.0.0|<=2.0.0"),
                )
            ],
            references=[Reference(url="https://example.com/with/more/info/CVE-2020-13371337")],
            date_published=timezone.now(),
            url="https://test.com",
        )

    def get_advisory1(self, created_by="test_pipeline"):
        from vulnerabilities.pipes.advisory import insert_advisory

        return insert_advisory(
            advisory=self.advisory_data1,
            pipeline_id=created_by,
        )

    def get_all_vulnerability_relationships_objects(self):
        return {
            "vulnerabilities": list(models.Vulnerability.objects.all()),
            "aliases": list(models.Alias.objects.all()),
            "references": list(models.VulnerabilityReference.objects.all()),
            "advisories": list(models.Advisory.objects.all()),
            "packages": list(models.Package.objects.all()),
            "references": list(models.VulnerabilityReference.objects.all()),
            "severity": list(models.VulnerabilitySeverity.objects.all()),
        }

    def test_vulnerability_pipes_importer_import_advisory(self):
        advisory1 = self.get_advisory1(created_by="test_importer_pipeline")
        import_advisory(advisory=advisory1, pipeline_id="test_importer_pipeline")
        all_vulnerability_relation_objects = self.get_all_vulnerability_relationships_objects()
        import_advisory(advisory=advisory1, pipeline_id="test_importer_pipeline")
        assert (
            all_vulnerability_relation_objects == self.get_all_vulnerability_relationships_objects()
        )

    def test_vulnerability_pipes_importer_import_advisory_different_pipelines(self):
        advisory1 = self.get_advisory1(created_by="test_importer_pipeline")
        import_advisory(advisory=advisory1, pipeline_id="test_importer1_pipeline")
        all_vulnerability_relation_objects = self.get_all_vulnerability_relationships_objects()
        import_advisory(advisory=advisory1, pipeline_id="test_importer2_pipeline")
        assert (
            all_vulnerability_relation_objects == self.get_all_vulnerability_relationships_objects()
        )

    def test_vulnerability_pipes_get_or_create_aliases(self):
        aliases = ["CVE-TEST-123", "CVE-TEST-124"]
        result_aliases_qs = get_or_create_aliases(aliases=aliases)
        result_aliases = [i.alias for i in result_aliases_qs]
        assert 2 == result_aliases_qs.count()
        assert "CVE-TEST-123" in result_aliases
        assert "CVE-TEST-124" in result_aliases

    def test_advisory_insert_without_url(self):
        with self.assertRaises(ValidationError):
            date = datetime.now()
            models.Advisory.objects.create(
                unique_content_id=compute_content_id(advisory_data=self.advisory_data1),
                summary=self.advisory_data1.summary,
                affected_packages=[pkg.to_dict() for pkg in self.advisory_data1.affected_packages],
                references=[ref.to_dict() for ref in self.advisory_data1.references],
                date_imported=date,
                date_collected=date,
                created_by="test_pipeline",
            )

    def test_advisory_insert_without_content_id(self):
        with self.assertRaises(ValidationError):
            date = datetime.now()
            models.Advisory.objects.create(
                url=self.advisory_data1.url,
                summary=self.advisory_data1.summary,
                affected_packages=[pkg.to_dict() for pkg in self.advisory_data1.affected_packages],
                references=[ref.to_dict() for ref in self.advisory_data1.references],
                date_imported=date,
                date_collected=date,
                created_by="test_pipeline",
            )

    def test_advisory_insert_no_duplicate_content_id(self):
        date = datetime.now()
        models.Advisory.objects.create(
            unique_content_id=compute_content_id(advisory_data=self.advisory_data1),
            url=self.advisory_data1.url,
            summary=self.advisory_data1.summary,
            affected_packages=[pkg.to_dict() for pkg in self.advisory_data1.affected_packages],
            references=[ref.to_dict() for ref in self.advisory_data1.references],
            date_imported=date,
            date_collected=date,
            created_by="test_pipeline",
        )

        with self.assertRaises(ValidationError):
            models.Advisory.objects.create(
                unique_content_id=compute_content_id(advisory_data=self.advisory_data1),
                url=self.advisory_data1.url,
                summary=self.advisory_data1.summary,
                affected_packages=[pkg.to_dict() for pkg in self.advisory_data1.affected_packages],
                references=[ref.to_dict() for ref in self.advisory_data1.references],
                date_imported=date,
                date_collected=date,
                created_by="test_pipeline",
            )


@pytest.fixture
def advisory_aliases():
    return ["CVE-2021-12345", "GHSA-xyz"]


@pytest.fixture
def advisory_references():
    return [
        Reference(reference_id="REF-1", url="https://example.com/advisory/1"),
        Reference(reference_id="REF-2", url="https://example.com/advisory/2"),
        Reference(reference_id="", url="https://example.com/advisory/3"),
        Reference(url="https://example.com/advisory/4"),
    ]


@pytest.fixture
def advisory_commit():
    return [
        PackageCommitPatchData(
            commit_hash="ef1659c01708b2111d6f06e2aa32f0f9d8768e10",
            vcs_url="https://github.com/aboutcode-org/vulnerablecode",
            patch_text="""
            @@ -2,3 +2,3 @@
            -old line
            +new line
            """,
        ),
        PackageCommitPatchData(
            commit_hash="eccbb45ac2d9c0eb7e22ea82d1fc49f9f4cda818",
            vcs_url="https://github.com/aboutcode-org/vulnerablecode",
        ),
    ]


@pytest.fixture
def advisory_severities():
    class Severity:
        def __init__(self, system, value, scoring_elements, published_at=None, url=None):
            self.system = system
            self.value = value
            self.scoring_elements = scoring_elements
            self.published_at = published_at
            self.url = url

    class System:
        def __init__(self, identifier):
            self.identifier = identifier

    return [
        Severity(
            System("CVSSv3"),
            "7.5",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            timezone.now(),
            "https://cvss.example.com",
        ),
    ]


@pytest.fixture
def advisory_weaknesses():
    return [79, 89]


@pytest.mark.django_db
def test_get_or_create_advisory_aliases(advisory_aliases):
    aliases = get_or_create_advisory_aliases(advisory_aliases)
    assert len(aliases) == len(advisory_aliases)
    for alias_obj in aliases:
        assert isinstance(alias_obj, AdvisoryAlias)
        assert alias_obj.alias in advisory_aliases


@pytest.mark.django_db
def test_get_or_create_advisory_references(advisory_references):
    refs = get_or_create_advisory_references(advisory_references)
    assert len(refs) == len(advisory_references)
    for ref in refs:
        assert isinstance(ref, AdvisoryReference)
        assert ref.url in [r.url for r in advisory_references]


@pytest.mark.django_db
def test_get_or_create_advisory_references_splits_long_bugzilla_buglist():
    bug_ids = [str(1935995 + i) for i in range(120)]
    buglist_url = "https://bugzilla.mozilla.org/buglist.cgi?bug_id=" + "%2C".join(bug_ids)
    assert len(buglist_url) > AdvisoryReference._meta.get_field("url").max_length
    nvd_url = "https://nvd.nist.gov/vuln/detail/CVE-2026-6785"
    references = [
        ReferenceV2(url=nvd_url),
        ReferenceV2(url=buglist_url, reference_type=AdvisoryReference.BUG),
    ]

    refs = get_or_create_advisory_references(references)

    expected_bug_urls = {
        "https://bugzilla.mozilla.org/show_bug.cgi?id=" + bug_id for bug_id in bug_ids
    }
    assert {ref.url for ref in refs} == expected_bug_urls | {nvd_url}
    bug_refs = [ref for ref in refs if ref.url != nvd_url]
    assert all(ref.reference_type == AdvisoryReference.BUG for ref in bug_refs)
    assert {ref.reference_id for ref in bug_refs} == set(bug_ids)


@pytest.mark.django_db
def test_get_or_create_advisory_references_keeps_short_bugzilla_buglist():
    buglist_url = "https://bugzilla.mozilla.org/buglist.cgi?bug_id=1935995%2C1999158"
    refs = get_or_create_advisory_references([ReferenceV2(url=buglist_url)])
    assert [ref.url for ref in refs] == [buglist_url]


@pytest.mark.django_db
def test_get_or_create_advisory_severities(advisory_severities):
    sevs = get_or_create_advisory_severities(advisory_severities)
    assert len(sevs) == len(advisory_severities)
    for sev in sevs:
        assert isinstance(sev, AdvisorySeverity)
        assert sev.scoring_system == advisory_severities[0].system.identifier
        assert sev.value == advisory_severities[0].value


@pytest.mark.django_db
def test_get_or_create_advisory_weaknesses(advisory_weaknesses):
    weaknesses = get_or_create_advisory_weaknesses(advisory_weaknesses)
    assert len(weaknesses) == len(advisory_weaknesses)
    for w in weaknesses:
        assert isinstance(w, AdvisoryWeakness)
        assert w.cwe_id in advisory_weaknesses


@pytest.mark.django_db
def test_get_or_create_advisory_commit(advisory_commit):
    commits = get_or_create_advisory_package_commit_patches(advisory_commit)
    assert len(commits) == len(advisory_commit)
    for commit in commits:
        assert isinstance(commit, PackageCommitPatch)
        assert commit.commit_hash in [c.commit_hash for c in advisory_commit]
        assert commit.vcs_url in [c.vcs_url for c in advisory_commit]


class TestLatestAdvisoryV2(TestCase):
    def setUp(self):
        self.logger = TestLogger()
        self.advisory1 = AdvisoryDataV2(
            summary="Test advisory old",
            aliases=["CVE-2025-0001"],
            references=[],
            severities=[],
            weaknesses=[],
            affected_packages=[
                AffectedPackageV2(
                    package=PackageURL.from_string("pkg:npm/foobar"),
                    affected_version_range=VersionRange.from_string("vers:npm/>3.2.1|<4.0.0"),
                    fixed_version_range=VersionRange.from_string("vers:npm/4.0.0"),
                    introduced_by_commit_patches=[],
                    fixed_by_commit_patches=[],
                ),
            ],
            patches=[],
            advisory_id="GHSA-1234",
            url="https://example.com/advisory",
        )

        self.advisory2 = AdvisoryDataV2(
            summary="Test advisory new",
            aliases=["CVE-2025-0001"],
            references=[],
            severities=[],
            weaknesses=[],
            affected_packages=[
                AffectedPackageV2(
                    package=PackageURL.from_string("pkg:npm/foobar"),
                    affected_version_range=VersionRange.from_string("vers:npm/>3.2.1|<4.0.0"),
                    fixed_version_range=VersionRange.from_string("vers:npm/4.0.0"),
                    introduced_by_commit_patches=[],
                    fixed_by_commit_patches=[],
                ),
                AffectedPackageV2(
                    package=PackageURL.from_string("pkg:npm/foobar"),
                    affected_version_range=None,
                    fixed_version_range=None,
                    introduced_by_commit_patches=[],
                    fixed_by_commit_patches=[
                        PackageCommitPatchData(
                            vcs_url="https://foobar.vcs/",
                            commit_hash="982f801f",
                        ),
                    ],
                ),
            ],
            patches=[],
            advisory_id="GHSA-1234",
            url="https://example.com/advisory",
        )

        insert_advisory_v2(
            advisory=self.advisory1,
            pipeline_id="test_pipeline_v2",
            logger=self.logger.write,
            datasource_id="test",
        )

    def test_latest_advisory_update_on_advisory_insert(self):
        adv_old = AdvisoryV2.objects.get(avid="test/GHSA-1234", is_latest=True)
        insert_advisory_v2(
            advisory=self.advisory2,
            pipeline_id="test_pipeline_v2",
            logger=self.logger.write,
            datasource_id="test",
        )
        adv_new = AdvisoryV2.objects.get(avid="test/GHSA-1234", is_latest=True)
        self.assertEqual("Test advisory old", adv_old.summary)
        self.assertEqual("Test advisory new", adv_new.summary)


class TestWithdrawnAdvisoryV2(TestCase):
    def setUp(self):
        self.logger = TestLogger()
        self.advisory1 = AdvisoryDataV2(
            summary="Test advisory old",
            aliases=["CVE-2025-0001"],
            references=[],
            severities=[],
            weaknesses=[],
            affected_packages=[
                AffectedPackageV2(
                    package=PackageURL.from_string("pkg:npm/foobar"),
                    affected_version_range=VersionRange.from_string("vers:npm/>=3.2.1|<=4.0.0"),
                    fixed_version_range=VersionRange.from_string("vers:npm/4.0.1"),
                    introduced_by_commit_patches=[],
                    fixed_by_commit_patches=[],
                ),
            ],
            patches=[],
            advisory_id="GHSA-1234",
            url="https://example.com/advisory",
        )

        self.advisory2 = AdvisoryDataV2(
            summary="Test advisory new",
            aliases=["CVE-2025-0001"],
            references=[],
            severities=[],
            weaknesses=[],
            affected_packages=[
                AffectedPackageV2(
                    package=PackageURL.from_string("pkg:npm/foobar"),
                    affected_version_range=VersionRange.from_string("vers:npm/>=3.2.1|<=4.0.0"),
                    fixed_version_range=VersionRange.from_string("vers:npm/4.0.1"),
                    introduced_by_commit_patches=[],
                    fixed_by_commit_patches=[],
                ),
            ],
            patches=[],
            advisory_id="GHSA-1234",
            status=AdvisoryStatus("Withdrawn"),
            url="https://example.com/advisory",
        )

        adv1 = insert_advisory_v2(
            advisory=self.advisory1,
            pipeline_id="test_pipeline_v2",
            logger=self.logger.write,
            datasource_id="test",
        )

        adv1.impacted_packages.all().update(last_range_unfurl_at=timezone.now())
        pipeline = MarkUnfurlVersionRangePipeline()
        pipeline.execute()

    def test_withdrawn_advisory_update(self):
        affected_package_count = PackageV2.objects.all_vulnerable().count()
        self.assertEqual(2, affected_package_count)

        adv1 = insert_advisory_v2(
            advisory=self.advisory2,
            pipeline_id="test_pipeline_v2",
            logger=self.logger.write,
            datasource_id="test",
        )

        adv1.impacted_packages.all().update(last_range_unfurl_at=timezone.now())
        pipeline = MarkUnfurlVersionRangePipeline()
        pipeline.execute()
        withdrawn_affected_package_count = PackageV2.objects.all_vulnerable().count()
        self.assertEqual(0, withdrawn_affected_package_count)

#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

from unittest.mock import patch

from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone
from jsonschema import Draft4Validator
from jsonschema.validators import extend
from packageurl import PackageURL
from rest_framework import status
from rest_framework.test import APIClient
from rest_framework.test import APITestCase
from univers.version_range import PypiVersionRange
from univers.version_range import VersionRange

from vulnerabilities.importer import AdvisoryDataV2
from vulnerabilities.importer import AdvisoryStatus
from vulnerabilities.importer import AffectedPackageV2
from vulnerabilities.importer import PackageCommitPatchData
from vulnerabilities.models import AdvisorySet
from vulnerabilities.models import AdvisorySetMember
from vulnerabilities.models import AdvisoryToDoV2
from vulnerabilities.models import ImpactedPackage
from vulnerabilities.models import ImpactedPackageAffecting
from vulnerabilities.models import PackageV2
from vulnerabilities.pipelines.v2_improvers.group_advisories_for_packages import (
    GroupAdvisoriesForPackages,
)
from vulnerabilities.pipelines.v2_improvers.mark_unfurl_version_range import (
    MarkUnfurlVersionRangePipeline,
)
from vulnerabilities.pipes.advisory import insert_advisory_v2
from vulnerabilities.tests.pipelines import TestLogger


class APIV3TestCase(APITestCase):
    def setUp(self):
        from vulnerabilities.models import ImpactedPackage

        self.logger = TestLogger()
        self.advisory = insert_advisory_v2(
            advisory=AdvisoryDataV2(
                summary="summary",
                advisory_id="GHSA-1234",
                url="https://example.com/advisory",
            ),
            pipeline_id="ghsa_pipeline_v2",
            datasource_id="ghsa",
            logger=self.logger.write,
        )
        self.advisory.save()

        self.package = PackageV2.objects.from_purl(purl="pkg:pypi/sample@1.0.0")
        self.package2 = PackageV2.objects.from_purl(purl="pkg:pypi/sample@2.0.0")
        self.impact = ImpactedPackage.objects.create(
            advisory=self.advisory,
            base_purl="pkg:pypi/sample",
        )
        self.impact.affecting_packages.add(self.package)
        self.impact.fixed_by_packages.add(self.package2)

        self.client = APIClient(enforce_csrf_checks=True)

        self.allow_request_patcher = patch(
            "vulnerabilities.throttling.PermissionBasedUserRateThrottle.allow_request",
            return_value=True,
        )
        self.allow_request_patcher.start()
        self.addCleanup(self.allow_request_patcher.stop)

        self.anon_patcher = patch(
            "rest_framework.throttling.AnonRateThrottle.allow_request",
            return_value=True,
        )
        self.anon_patcher.start()
        self.addCleanup(self.anon_patcher.stop)

    def get_package_response_validator(self):
        response = self.client.get(
            reverse("schema"),
            HTTP_ACCEPT="application/vnd.oai.openapi+json",
            HTTP_USER_AGENT="VCIO_API_AGENT",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        schema = response.json()
        path = reverse("package-v3-list").rstrip("/") + "/"
        responses = schema["paths"][path]["post"]["responses"]
        self.assertIn("200", responses)
        self.assertNotIn("201", responses)
        response_schema = responses["200"]["content"]["application/json"]["schema"]

        def validate_type(validator, expected_type, instance, field_schema):
            # OpenAPI 3.0 uses nullable instead of JSON Schema's null type.
            if instance is None and field_schema.get("nullable"):
                return
            yield from Draft4Validator.VALIDATORS["type"](
                validator, expected_type, instance, field_schema
            )

        validator_class = extend(Draft4Validator, {"type": validate_type})
        return validator_class({**response_schema, "components": schema["components"]})

    def test_packages_post_without_details(self):
        url = reverse("package-v3-list")

        with self.assertNumQueries(4):
            response = self.client.post(
                url,
                data={
                    "purls": ["pkg:pypi/sample@1.0.0"],
                    "details": False,
                },
                format="json",
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        results = response.data["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0], "pkg:pypi/sample@1.0.0")
        self.get_package_response_validator().validate(response.json())

    def test_packages_post_with_details(self):
        url = reverse("package-v3-list")

        with self.assertNumQueries(11):
            response = self.client.post(
                url,
                data={
                    "purls": ["pkg:pypi/sample@1.0.0"],
                    "details": True,
                },
                format="json",
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        pkg = response.data["results"][0]
        self.assertEqual(pkg["purl"], "pkg:pypi/sample@1.0.0")
        self.get_package_response_validator().validate(response.json())

    def test_packages_response_schema_accepts_empty_results(self):
        validator = self.get_package_response_validator()
        for details in (False, True):
            with self.subTest(details=details):
                response = self.client.post(
                    reverse("package-v3-list"),
                    data={"purls": ["pkg:pypi/missing@1.0.0"], "details": details},
                    format="json",
                    HTTP_USER_AGENT="VCIO_API_AGENT",
                )
                self.assertEqual(response.status_code, status.HTTP_200_OK)
                self.assertEqual(response.data["results"], [])
                validator.validate(response.json())

    def test_packages_response_schema_rejects_invalid_responses(self):
        validator = self.get_package_response_validator()
        for invalid_response in (
            ["pkg:pypi/sample@1.0.0"],
            {"count": 1, "next": None, "previous": None, "results": [123]},
            {"count": 1, "next": None, "previous": None, "results": [{}]},
            {"count": 1, "next": None, "previous": None},
        ):
            with self.subTest(response=invalid_response):
                self.assertFalse(validator.is_valid(invalid_response))

    def test_packages_response_schema_accepts_null_versions(self):
        package = PackageV2.objects.from_purl(purl="pkg:pypi/isolated@1.0.0")
        response = self.client.post(
            reverse("package-v3-list"),
            data={"purls": [package.package_url], "details": True},
            format="json",
            HTTP_USER_AGENT="VCIO_API_AGENT",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        package_data = response.data["results"][0]
        self.assertIsNone(package_data["next_non_vulnerable_version"])
        self.assertIsNone(package_data["latest_non_vulnerable_version"])
        self.assertIsNone(package_data["risk_score"])
        self.get_package_response_validator().validate(response.json())

    def test_packages_response_schema_accepts_all_vulnerable_purls(self):
        response = self.client.post(
            reverse("package-v3-list"),
            data={"purls": []},
            format="json",
            HTTP_USER_AGENT="VCIO_API_AGENT",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["results"], ["pkg:pypi/sample@1.0.0"])
        self.get_package_response_validator().validate(response.json())

    def test_packages_response_schema_accepts_advisory_limit_urls(self):
        package = PackageV2.objects.from_purl(purl="pkg:generic/sample@1.0.0")
        for advisory_id in ("ADV-1", "ADV-2"):
            advisory = insert_advisory_v2(
                advisory=AdvisoryDataV2(
                    summary="Sample advisory",
                    advisory_id=advisory_id,
                    url=f"https://example.com/{advisory_id}",
                ),
                pipeline_id="sample_pipeline_v2",
                datasource_id="sample",
                logger=self.logger.write,
            )
            advisory._all_impacts_unfurled_at = timezone.now()
            advisory.save()
            impact = ImpactedPackage.objects.create(
                advisory=advisory, base_purl="pkg:generic/sample"
            )
            impact.affecting_packages.add(package)
            impact.fixed_by_packages.add(package)

        response = self.client.post(
            reverse("package-v3-list"),
            data={"purls": [package.package_url], "details": True, "max_advisories": 1},
            format="json",
            HTTP_USER_AGENT="VCIO_API_AGENT",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        package_data = response.data["results"][0]
        self.assertNotIn("affected_by_vulnerabilities", package_data)
        self.assertNotIn("fixing_vulnerabilities", package_data)
        self.assertIn("affected_by_vulnerabilities_url", package_data)
        self.assertIn("fixing_vulnerabilities_url", package_data)
        self.get_package_response_validator().validate(response.json())

    def test_v3_pagination_uses_forwarded_https(self):
        self.impact.affecting_packages.add(self.package2)
        advisory = insert_advisory_v2(
            advisory=AdvisoryDataV2(
                summary="Another advisory",
                advisory_id="GHSA-5678",
                url="https://example.com/another-advisory",
            ),
            pipeline_id="ghsa_pipeline_v2",
            datasource_id="ghsa",
            logger=self.logger.write,
        )
        impact = ImpactedPackage.objects.create(advisory=advisory, base_purl="pkg:pypi/sample")
        impact.affecting_packages.add(self.package)

        for endpoint in ("package-v3-list", "advisory-v3-list"):
            with self.subTest(endpoint=endpoint):
                url = reverse(endpoint)
                data = {"purls": [self.package.package_url, self.package2.package_url]}
                headers = {
                    "HTTP_HOST": "testserver",
                    "HTTP_USER_AGENT": "VCIO_API_AGENT",
                    "HTTP_X_FORWARDED_PROTO": "https",
                }
                first_page = self.client.post(
                    f"{url}?page_size=1", data=data, format="json", **headers
                )
                self.assertEqual(first_page.status_code, status.HTTP_200_OK)
                self.assertGreaterEqual(first_page.data["count"], 2)
                self.assertEqual(
                    first_page.data["next"], f"https://testserver{url}?page=2&page_size=1"
                )
                self.assertIsNone(first_page.data["previous"])

                second_page = self.client.post(
                    f"{url}?page=2&page_size=1", data=data, format="json", **headers
                )
                self.assertEqual(second_page.status_code, status.HTTP_200_OK)
                self.assertEqual(
                    second_page.data["previous"], f"https://testserver{url}?page_size=1"
                )
                if endpoint == "package-v3-list":
                    validator = self.get_package_response_validator()
                    validator.validate(first_page.json())
                    validator.validate(second_page.json())

    def test_packages_post_with_details_fixing_vulnerabilities(self):
        url = reverse("package-v3-list")
        GroupAdvisoriesForPackages().execute()

        with self.assertNumQueries(12):
            response = self.client.post(
                url,
                data={
                    "purls": ["pkg:pypi/sample@2.0.0"],
                    "details": True,
                },
                format="json",
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        pkg = response.data["results"][0]
        fixing_vulnerability = pkg["fixing_vulnerabilities"][0]

        self.assertEqual(fixing_vulnerability["advisory_id"], "GHSA-1234")
        self.assertEqual(fixing_vulnerability["advisory_uid"], "ghsa/GHSA-1234")
        self.assertEqual(fixing_vulnerability["datasource_id"], "ghsa")
        self.assertEqual(pkg["next_non_vulnerable_version"], "2.0.0")
        self.get_package_response_validator().validate(response.json())

    def test_advisories_post(self):
        url = reverse("advisory-v3-list")

        with self.assertNumQueries(11):
            response = self.client.post(
                url,
                data={"purls": ["pkg:pypi/sample@1.0.0"]},
                format="json",
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        advisory = response.data["results"][0]
        self.assertEqual(advisory["advisory_id"], "GHSA-1234")
        self.assertEqual(advisory["advisory_uid"], "ghsa/GHSA-1234")
        self.assertEqual(advisory["datasource_id"], "ghsa")

    def test_affected_by_advisories_list(self):
        url = reverse("affected-by-advisories-list")

        with self.assertNumQueries(12):
            response = self.client.get(
                url, {"purl": "pkg:pypi/sample@1.0.0"}, HTTP_USER_AGENT="VCIO_API_AGENT"
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        results = response.data["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["advisory_id"], "GHSA-1234")
        self.assertEqual(results[0]["datasource_id"], "ghsa")

    def test_fixing_advisories_list_empty(self):
        url = reverse("fixing-advisories-list")

        with self.assertNumQueries(3):
            response = self.client.get(
                url, {"purl": "pkg:pypi/sample@1.0.0"}, HTTP_USER_AGENT="VCIO_API_AGENT"
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(response.data["results"]), 0)

    def test_fixing_advisories_list(self):
        url = reverse("fixing-advisories-list")

        with self.assertNumQueries(11):
            response = self.client.get(
                url, {"purl": "pkg:pypi/sample@2.0.0"}, HTTP_USER_AGENT="VCIO_API_AGENT"
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        results = response.data["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["advisory_id"], "GHSA-1234")
        self.assertEqual(results[0]["datasource_id"], "ghsa")

    def test_packages_pagination(self):
        url = reverse("package-v3-list")

        response = self.client.post(
            url, data={"purls": []}, format="json", HTTP_USER_AGENT="VCIO_API_AGENT"
        )

        self.assertEqual(response.status_code, 200)

        self.assertIn("count", response.data)
        self.assertEqual(response.data["count"], 1)
        self.assertIn("results", response.data)
        self.assertIn("next", response.data)

    def test_packages_ignore_qualifiers_subpath(self):
        url = reverse("package-v3-list")

        response = self.client.post(
            url,
            data={
                "purls": ["pkg:pypi/sample@1.0.0?foo=bar"],
                "ignore_qualifiers_subpath": True,
                "details": False,
            },
            format="json",
            HTTP_USER_AGENT="VCIO_API_AGENT",
        )

        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(len(response.data["results"]), 1)
        self.assertIn("pkg:pypi/sample@1.0.0", response.data["results"])


class APIV3TestCaseOnePackageMultipleAdvisories(APITestCase):
    def setUp(self):
        from vulnerabilities.importer import AdvisoryDataV2
        from vulnerabilities.importer import AffectedPackageV2

        affected_packages = []
        affected_packages.append(
            AffectedPackageV2(
                package=PackageURL(type="pypi", name="sample"),
                affected_version_range=PypiVersionRange.from_string("vers:pypi/=1.0.0"),
            )
        )

        for i in range(1, 102):
            advisory = AdvisoryDataV2(
                advisory_id=f"GHSA-1234{i}",
                aliases=[f"CVE-2021-1234{i}"],
                summary="Sample advisory",
                affected_packages=affected_packages,
                url="https://example.com/advisory",
                original_advisory_text="Sample advisory text",
            )

            advisory_obj = insert_advisory_v2(advisory, "ghsa_importer", print, "ghsa", 100)
            cur = timezone.now()
            advisory_obj._all_impacts_unfurled_at = cur
            advisory_obj.save()

        self.client = APIClient(enforce_csrf_checks=True)
        self.allow_request_patcher = patch(
            "vulnerabilities.throttling.PermissionBasedUserRateThrottle.allow_request",
            return_value=True,
        )
        self.allow_request_patcher.start()
        self.addCleanup(self.allow_request_patcher.stop)

        self.anon_patcher = patch(
            "rest_framework.throttling.AnonRateThrottle.allow_request",
            return_value=True,
        )
        self.anon_patcher.start()
        self.addCleanup(self.anon_patcher.stop)

    def test_advisories_post(self):
        url = reverse("advisory-v3-list")

        with self.assertNumQueries(11):
            response = self.client.post(
                url,
                data={"purls": ["pkg:pypi/sample@1.0.0"]},
                format="json",
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(response.data["results"]), 100)
        advisory = response.data["results"][0]
        self.assertContains(response, "GHSA-12341")


class APIV3TestCaseOneAdvisoryMultiplePackages(APITestCase):
    def setUp(self):
        from vulnerabilities.importer import AdvisoryDataV2
        from vulnerabilities.importer import AffectedPackageV2

        affected_packages = []
        for i in range(1, 102):
            affected_packages.append(
                AffectedPackageV2(
                    package=PackageURL(type="pypi", name=f"sample{i}"),
                    affected_version_range=PypiVersionRange.from_string("vers:pypi/=1.0.0"),
                )
            )

        advisory = AdvisoryDataV2(
            advisory_id=f"GHSA-1234{i}",
            aliases=[f"CVE-2021-1234{i}"],
            summary="Sample advisory",
            affected_packages=affected_packages,
            url="https://example.com/advisory",
            original_advisory_text="Sample advisory text",
        )

        advisory_obj = insert_advisory_v2(advisory, "ghsa_importer", print, "ghsa", 100)
        cur = timezone.now()
        advisory_obj._all_impacts_unfurled_at = cur
        advisory_obj.save()

        self.client = APIClient(enforce_csrf_checks=True)

        self.allow_request_patcher = patch(
            "vulnerabilities.throttling.PermissionBasedUserRateThrottle.allow_request",
            return_value=True,
        )
        self.allow_request_patcher.start()
        self.addCleanup(self.allow_request_patcher.stop)

        self.anon_patcher = patch(
            "rest_framework.throttling.AnonRateThrottle.allow_request",
            return_value=True,
        )
        self.anon_patcher.start()
        self.addCleanup(self.anon_patcher.stop)

    def test_get_all_vulnerable_purls(self):
        url = reverse("package-v3-list")

        with self.assertNumQueries(4):
            response = self.client.post(
                url,
                data={
                    "purls": [],
                },
                format="json",
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        results = response.data["results"]
        self.assertEqual(len(results), 100)
        self.assertIn("next", response.data)


class PackageCommitPatchTests(APITestCase):
    def setUp(self):
        self.logger = TestLogger()
        self.advisory = AdvisoryDataV2(
            advisory_id="AVID-123",
            aliases=[],
            affected_packages=[
                AffectedPackageV2(
                    package=PackageURL(type="pypi", name="sample"),
                    affected_version_range=PypiVersionRange.from_string("vers:pypi/=1.0.0"),
                    introduced_by_commit_patches=[
                        PackageCommitPatchData(
                            vcs_url="https://github.com/aboutcode-org/sample",
                            commit_hash="06580c7f99c6fde7bcf18e30bdcc61f081430957",
                        )
                    ],
                    fixed_by_commit_patches=[
                        PackageCommitPatchData(
                            vcs_url="https://github.com/aboutcode-org/sample",
                            commit_hash="98e516011d6e096e25247b82fc5f196bbeecff10",
                        )
                    ],
                )
            ],
            url="https://github.com/aboutcode-org/sample",
        )

        self.allow_request_patcher = patch(
            "vulnerabilities.throttling.PermissionBasedUserRateThrottle.allow_request",
            return_value=True,
        )
        self.allow_request_patcher.start()
        self.addCleanup(self.allow_request_patcher.stop)

        self.anon_patcher = patch(
            "rest_framework.throttling.AnonRateThrottle.allow_request",
            return_value=True,
        )
        self.anon_patcher.start()
        self.addCleanup(self.anon_patcher.stop)

        self.advisory = insert_advisory_v2(
            advisory=self.advisory,
            pipeline_id="importer_1",
            logger=self.logger.write,
            datasource_id="test_source",
        )
        self.advisory.is_latest = True
        self.advisory._all_impacts_unfurled_at = timezone.now()
        self.advisory.save()
        self.package, _ = PackageV2.objects.get_or_create(
            package_url="pkg:pypi/sample@1.0.0",
            defaults={"name": "sample", "type": "pypi", "version": "1.0.0"},
        )

        impacted_package = ImpactedPackage.objects.get(advisory=self.advisory)
        ImpactedPackageAffecting.objects.get_or_create(
            package=self.package,
            impacted_package=impacted_package,
        )
        adv_set = AdvisorySet.objects.create(
            package=self.package, primary_advisory=self.advisory, relation_type="affecting"
        )
        AdvisorySetMember.objects.create(advisory_set=adv_set, advisory=self.advisory)

        self.client = APIClient(enforce_csrf_checks=True)

    def test_packages_commit_patch(self):
        url = reverse("package-v3-list")
        response = self.client.post(
            url,
            data={"purls": ["pkg:pypi/sample@1.0.0"], "details": True, "reachability": True},
            format="json",
            HTTP_USER_AGENT="VCIO_API_AGENT",
        )

        assert response.status_code == 200
        results = response.data["results"]
        assert len(results) == 1
        pkg = results[0]
        assert pkg["purl"] == "pkg:pypi/sample@1.0.0"

        vulns = pkg.get("affected_by_vulnerabilities", [])
        assert len(vulns) == 1
        advisory_data = vulns[0]

        assert advisory_data["advisory_id"] == "AVID-123"
        assert advisory_data["datasource_id"] == "test_source"
        assert advisory_data["introduced_in_patches"] == [
            {
                "commit_hash": "06580c7f99c6fde7bcf18e30bdcc61f081430957",
                "vcs_url": "https://github.com/aboutcode-org/sample",
            }
        ]

        assert advisory_data["fixed_in_patches"] == [
            {
                "commit_hash": "98e516011d6e096e25247b82fc5f196bbeecff10",
                "vcs_url": "https://github.com/aboutcode-org/sample",
            }
        ]


class PackageCommitPatchComplexTest(APITestCase):
    def setUp(self):
        self.package, _ = PackageV2.objects.get_or_create(
            package_url="pkg:pypi/sample@1.0.0",
            defaults={"name": "sample", "type": "pypi", "version": "1.0.0"},
        )

        self.allow_request_patcher = patch(
            "vulnerabilities.throttling.PermissionBasedUserRateThrottle.allow_request",
            return_value=True,
        )
        self.allow_request_patcher.start()
        self.addCleanup(self.allow_request_patcher.stop)

        self.anon_patcher = patch(
            "rest_framework.throttling.AnonRateThrottle.allow_request",
            return_value=True,
        )
        self.anon_patcher.start()
        self.addCleanup(self.anon_patcher.stop)

        self.advisory_data = AdvisoryDataV2(
            advisory_id="AVID-123",
            aliases=[],
            affected_packages=[
                AffectedPackageV2(
                    package=PackageURL(type="pypi", name="sample"),
                    affected_version_range=PypiVersionRange.from_string("vers:pypi/=1.0.0"),
                    introduced_by_commit_patches=[
                        PackageCommitPatchData(
                            vcs_url="https://github.com/aboutcode-org/sample",
                            commit_hash="06580c7f99c6fde7bcf18e30bdcc61f081430957",
                        )
                    ],
                    fixed_by_commit_patches=[
                        PackageCommitPatchData(
                            vcs_url="https://github.com/aboutcode-org/sample",
                            commit_hash="98e516011d6e096e25247b82fc5f196bbeecff10",
                        )
                    ],
                )
            ],
            url="https://github.com/aboutcode-org/sample",
        )

        self.advisory = insert_advisory_v2(self.advisory_data, "importer_1", print, 100)
        self.advisory.is_latest = True
        self.advisory._all_impacts_unfurled_at = timezone.now()
        self.advisory.save()

        impacted_package = ImpactedPackage.objects.get(advisory=self.advisory)
        ImpactedPackageAffecting.objects.get_or_create(
            package=self.package,
            impacted_package=impacted_package,
        )

        self.adv_set = AdvisorySet.objects.create(
            package=self.package, primary_advisory=self.advisory, relation_type="affecting"
        )
        AdvisorySetMember.objects.create(advisory_set=self.adv_set, advisory=self.advisory)

        self.member_advisory_data = AdvisoryDataV2(
            advisory_id="AVID-456",
            aliases=[],
            affected_packages=[
                AffectedPackageV2(
                    package=PackageURL(type="pypi", name="sample"),
                    affected_version_range=PypiVersionRange.from_string("vers:pypi/=1.0.0"),
                    introduced_by_commit_patches=[
                        PackageCommitPatchData(
                            vcs_url="https://github.com/aboutcode-org/sample",
                            commit_hash="98e516011d6e096e25247b82fc5f196bbeecff10",
                        )
                    ],
                    fixed_by_commit_patches=[
                        PackageCommitPatchData(
                            vcs_url="https://github.com/aboutcode-org/sample",
                            commit_hash="2fc5f196bbeecff1098e516011d6e096e25247b8",
                        )
                    ],
                )
            ],
            url="https://github.com/aboutcode-org/sample-member",
        )

        self.member_advisory = insert_advisory_v2(
            self.member_advisory_data, "importer_1", print, 100
        )
        self.member_advisory.is_latest = True
        self.member_advisory._all_impacts_unfurled_at = timezone.now()
        self.member_advisory.save()

        member_impacted_package = ImpactedPackage.objects.get(advisory=self.member_advisory)
        ImpactedPackageAffecting.objects.get_or_create(
            package=self.package,
            impacted_package=member_impacted_package,
        )

        AdvisorySetMember.objects.create(advisory_set=self.adv_set, advisory=self.member_advisory)
        self.client = APIClient(enforce_csrf_checks=True)

    def test_packages_commit_patch(self):
        url = reverse("package-v3-list")
        response = self.client.post(
            url,
            data={"purls": ["pkg:pypi/sample@1.0.0"], "details": True, "reachability": True},
            format="json",
            HTTP_USER_AGENT="VCIO_API_AGENT",
        )

        assert response.status_code == 200
        results = response.data["results"]
        pkg = results[0]
        vulns = pkg.get("affected_by_vulnerabilities", [])
        advisory_data = vulns[0]

        assert advisory_data["advisory_id"] == "AVID-123"
        assert {
            "commit_hash": "06580c7f99c6fde7bcf18e30bdcc61f081430957",
            "vcs_url": "https://github.com/aboutcode-org/sample",
        } in advisory_data["introduced_in_patches"]

    def test_advisory_set_member_patches_aggregation(self):
        url = reverse("package-v3-list")

        with patch("vulnerabilities.views.TYPES_WITH_MULTIPLE_IMPORTERS", ["pypi"]):
            response = self.client.post(
                url,
                data={"purls": ["pkg:pypi/sample@1.0.0"], "details": True, "reachability": True},
                format="json",
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        assert response.status_code == 200
        results = response.data["results"]
        assert len(results) == 1

        pkg = results[0]
        vulns = pkg.get("affected_by_vulnerabilities", [])
        assert len(vulns) == 1
        advisory_data = vulns[0]
        assert advisory_data["advisory_id"] == "AVID-123"

        introduced_hashes = [
            patch["commit_hash"] for patch in advisory_data["introduced_in_patches"]
        ]
        assert "06580c7f99c6fde7bcf18e30bdcc61f081430957" in introduced_hashes
        assert "98e516011d6e096e25247b82fc5f196bbeecff10" in introduced_hashes

        fixed_hashes = [patch["commit_hash"] for patch in advisory_data["fixed_in_patches"]]
        assert "98e516011d6e096e25247b82fc5f196bbeecff10" in fixed_hashes
        assert "2fc5f196bbeecff1098e516011d6e096e25247b8" in fixed_hashes


class TestPackageTypesView(APITestCase):
    def setUp(self):
        self.allow_request_patcher = patch(
            "vulnerabilities.throttling.PermissionBasedUserRateThrottle.allow_request",
            return_value=True,
        )
        self.allow_request_patcher.start()
        self.addCleanup(self.allow_request_patcher.stop)

        self.anon_patcher = patch(
            "rest_framework.throttling.AnonRateThrottle.allow_request",
            return_value=True,
        )
        self.anon_patcher.start()
        self.addCleanup(self.anon_patcher.stop)

    def test_returns_distinct_types_and_caches_response(self):
        cache.delete("package_types")

        PackageV2.objects.create(
            package_url="pkg:npm/test1@1.0.0",
            plain_package_url="pkg:npm/test1",
            type="npm",
            name="test1",
        )

        PackageV2.objects.create(
            package_url="pkg:npm/test2@1.0.0",
            plain_package_url="pkg:npm/test2",
            type="npm",
            name="test2",
        )

        PackageV2.objects.create(
            package_url="pkg:pypi/test@1.0.0",
            plain_package_url="pkg:pypi/test",
            type="pypi",
            name="test",
        )

        client = APIClient(enforce_csrf_checks=True)

        response = client.get(reverse("package-types-list"), HTTP_USER_AGENT="VCIO_API_AGENT")

        assert response.status_code == 200
        assert response.json() == ["npm", "pypi"]

        assert cache.get("package_types") == ["npm", "pypi"]


class APIV3TestCaseAdvisoryTODO(APITestCase):
    def setUp(self):
        logger = TestLogger()
        from vulnerabilities.importer import AdvisoryDataV2
        from vulnerabilities.importer import AffectedPackageV2

        affected_packages1 = [
            (
                AffectedPackageV2(
                    package=PackageURL(type="pypi", name=f"sample"),
                    fixed_version_range=PypiVersionRange.from_string("vers:pypi/=1.0.0"),
                )
            )
        ]

        advisory1 = AdvisoryDataV2(
            advisory_id="GHSA-4321",
            aliases=["CVE-2021-4321"],
            summary="Sample advisory",
            affected_packages=affected_packages1,
            url="https://example.com/advisory",
            original_advisory_text="Sample advisory text",
        )
        advisory_obj1 = insert_advisory_v2(advisory1, "ghsa_importer", logger.write, "ghsa", 100)
        cur = timezone.now()
        advisory_obj1._all_impacts_unfurled_at = cur
        advisory_obj1.save()

        affected_packages = [
            (
                AffectedPackageV2(
                    package=PackageURL(type="pypi", name=f"sample"),
                    affected_version_range=PypiVersionRange.from_string("vers:pypi/=1.0.0"),
                )
            )
        ]

        advisory = AdvisoryDataV2(
            advisory_id="GHSA-1234",
            aliases=["CVE-2021-1234"],
            summary="Sample advisory",
            affected_packages=affected_packages,
            url="https://example.com/advisory",
            original_advisory_text="Sample advisory text",
        )

        advisory_obj = insert_advisory_v2(advisory, "ghsa_importer", logger.write, "ghsa", 100)
        cur = timezone.now()
        advisory_obj._all_impacts_unfurled_at = cur
        advisory_obj.save()

        todo = AdvisoryToDoV2.objects.create(
            related_advisories_id="d1a9088a718d7f6f63676ccead5c",
            alias="GHSA-1234",
            advisories_count=1,
            issue_type="CONFLICTING_AFFECTED_PACKAGES",
        )
        todo.advisories.add(advisory_obj)

        GroupAdvisoriesForPackages().execute()

        self.client = APIClient(enforce_csrf_checks=True)

        self.allow_request_patcher = patch(
            "vulnerabilities.throttling.PermissionBasedUserRateThrottle.allow_request",
            return_value=True,
        )
        self.allow_request_patcher.start()
        self.addCleanup(self.allow_request_patcher.stop)

        self.anon_patcher = patch(
            "rest_framework.throttling.AnonRateThrottle.allow_request",
            return_value=True,
        )
        self.anon_patcher.start()
        self.addCleanup(self.anon_patcher.stop)

    def test_get_todo_count_in_package_endpoint(self):
        url = reverse("package-v3-list")

        with self.assertNumQueries(14):
            response = self.client.post(
                url,
                data={
                    "purls": ["pkg:pypi/sample@1.0.0"],
                    "details": True,
                },
                format="json",
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        results = response.data["results"]
        self.assertEqual(results[0]["affected_by_vulnerabilities"][0]["todo_count"], 1)

    def test_get_todo_count_in_affected_by_advisories_endpoint(self):
        url = reverse("affected-by-advisories-list")

        with self.assertNumQueries(12):
            response = self.client.get(
                url,
                data={
                    "purl": "pkg:pypi/sample@1.0.0",
                },
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        results = response.data["results"]
        self.assertEqual(results[0]["todo_count"], 1)

    def test_get_todo_count_in_fixing_advisories_endpoint(self):
        url = reverse("fixing-advisories-list")

        with self.assertNumQueries(11):
            response = self.client.get(
                url,
                data={
                    "purl": "pkg:pypi/sample@1.0.0",
                },
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        results = response.data["results"]
        self.assertEqual(results[0]["todo_count"], 0)


class APIV3TestCaseCuratedAdvisory(APITestCase):
    def setUp(self):
        logger = TestLogger()
        from vulnerabilities.importer import AdvisoryDataV2
        from vulnerabilities.importer import AffectedPackageV2

        affected_packages1 = [
            (
                AffectedPackageV2(
                    package=PackageURL(type="pypi", name=f"sample"),
                    fixed_version_range=PypiVersionRange.from_string("vers:pypi/=1.0.0"),
                )
            )
        ]

        advisory1 = AdvisoryDataV2(
            advisory_id="GHSA-4321",
            aliases=["CVE-2021-4321"],
            summary="Sample advisory",
            affected_packages=affected_packages1,
            url="https://example.com/advisory",
            original_advisory_text="Sample advisory text",
        )
        advisory_obj1 = insert_advisory_v2(advisory1, "ghsa_importer", logger.write, "ghsa", 100)
        cur = timezone.now()
        advisory_obj1._all_impacts_unfurled_at = cur
        advisory_obj1.save()

        todo = AdvisoryToDoV2.objects.create(
            related_advisories_id="d1a9088a718d7f6f63676ccead5c",
            alias="GHSA-4321",
            advisories_count=1,
            issue_type="CONFLICTING_AFFECTED_PACKAGES",
        )
        todo.advisories.add(advisory_obj1)

        affected_packages = [
            (
                AffectedPackageV2(
                    package=PackageURL(type="pypi", name=f"sample"),
                    affected_version_range=PypiVersionRange.from_string("vers:pypi/=1.0.0"),
                )
            )
        ]

        advisory = AdvisoryDataV2(
            advisory_id="curation/GHSA-1234",
            aliases=["CVE-2021-1234"],
            summary="Sample advisory",
            affected_packages=affected_packages,
            url="https://example.com/advisory",
            original_advisory_text="Sample advisory text",
        )

        advisory_obj = insert_advisory_v2(
            advisory, "curation_importer", logger.write, "curation", 100
        )
        cur = timezone.now()
        advisory_obj._all_impacts_unfurled_at = cur
        advisory_obj.is_curation = True
        advisory_obj.save()
        advisory_obj.resolves_todos.add(todo)

        GroupAdvisoriesForPackages().execute()

        self.client = APIClient(enforce_csrf_checks=True)

        self.allow_request_patcher = patch(
            "vulnerabilities.throttling.PermissionBasedUserRateThrottle.allow_request",
            return_value=True,
        )
        self.allow_request_patcher.start()
        self.addCleanup(self.allow_request_patcher.stop)

        self.anon_patcher = patch(
            "rest_framework.throttling.AnonRateThrottle.allow_request",
            return_value=True,
        )
        self.anon_patcher.start()
        self.addCleanup(self.anon_patcher.stop)

    def test_get_curating_advisories_in_package_endpoint(self):
        url = reverse("package-v3-list")

        with self.assertNumQueries(15):
            response = self.client.post(
                url,
                data={
                    "purls": ["pkg:pypi/sample@1.0.0"],
                    "details": True,
                },
                format="json",
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        results = response.data["results"]
        affected_by_vulnerabilities = results[0]["affected_by_vulnerabilities"][0]

        self.assertEqual(affected_by_vulnerabilities["is_curation"], True)
        self.assertEqual(
            affected_by_vulnerabilities["curating_advisories"],
            ["http://testserver/advisories/ghsa/GHSA-4321"],
        )

    def test_get_curating_advisories_in_affected_by_advisory_endpoint(self):
        url = reverse("affected-by-advisories-list")

        with self.assertNumQueries(13):
            response = self.client.get(
                url,
                data={
                    "purl": "pkg:pypi/sample@1.0.0",
                },
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        results = response.data["results"][0]

        self.assertEqual(results["is_curation"], True)
        self.assertEqual(
            results["curating_advisories"], ["http://testserver/advisories/ghsa/GHSA-4321"]
        )

    def test_get_curating_advisories_in_advisory_endpoint(self):
        url = reverse("fixing-advisories-list")

        with self.assertNumQueries(11):
            response = self.client.get(
                url,
                data={
                    "purl": "pkg:pypi/sample@1.0.0",
                },
                HTTP_USER_AGENT="VCIO_API_AGENT",
            )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        results = response.data["results"][0]

        self.assertEqual(results["is_curation"], False)
        self.assertEqual(results["curating_advisories"], [])


class APIV3WithdrawnTestCase(APITestCase):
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

        self.client = APIClient(enforce_csrf_checks=True)
        self.allow_request_patcher = patch(
            "vulnerabilities.throttling.PermissionBasedUserRateThrottle.allow_request",
            return_value=True,
        )
        self.allow_request_patcher.start()
        self.addCleanup(self.allow_request_patcher.stop)

        self.anon_patcher = patch(
            "rest_framework.throttling.AnonRateThrottle.allow_request",
            return_value=True,
        )
        self.anon_patcher.start()
        self.addCleanup(self.anon_patcher.stop)

    def test_withdrawn_advisory_update(self):
        url = reverse("package-v3-list")
        response = self.client.post(
            url,
            data={
                "purls": ["pkg:npm/foobar@3.2.1"],
                "details": False,
            },
            format="json",
            HTTP_USER_AGENT="VCIO_API_AGENT",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = response.data["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0], "pkg:npm/foobar@3.2.1")

        adv1 = insert_advisory_v2(
            advisory=self.advisory2,
            pipeline_id="test_pipeline_v2",
            logger=self.logger.write,
            datasource_id="test",
        )
        adv1.impacted_packages.all().update(last_range_unfurl_at=timezone.now())
        pipeline = MarkUnfurlVersionRangePipeline()
        pipeline.execute()

        response = self.client.post(
            url,
            data={
                "purls": ["pkg:npm/foobar@3.2.1"],
                "details": False,
            },
            format="json",
            HTTP_USER_AGENT="VCIO_API_AGENT",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        results = response.data["results"]
        self.assertEqual(len(results), 0)

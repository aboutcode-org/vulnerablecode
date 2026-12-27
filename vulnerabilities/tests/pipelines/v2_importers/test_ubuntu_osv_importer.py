#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#


from pathlib import Path
from unittest.mock import MagicMock
from unittest.mock import patch

from django.test import TestCase

from vulnerabilities.models import AdvisoryV2
from vulnerabilities.pipelines.v2_importers.ubuntu_osv_importer import UbuntuOSVImporterPipeline
from vulnerabilities.tests import util_tests
from vulnerabilities.tests.pipelines import TestLogger

TEST_DATA = Path(__file__).parent.parent.parent / "test_data" / "ubuntu"


class TestUbuntuOSVImporterPipeline(TestCase):
    def setUp(self):
        self.logger = TestLogger()

    @patch(
        "vulnerabilities.pipelines.v2_importers.ubuntu_osv_importer.UbuntuOSVImporterPipeline.clone"
    )
    def test_ubuntu_advisories_v2(self, mock_clone):
        mock_clone.__name__ = "clone"
        pipeline = UbuntuOSVImporterPipeline()
        pipeline.advisories_path = TEST_DATA / "ubuntu_security_notices"
        pipeline.vcs_response = None
        pipeline.log = self.logger.write
        pipeline.execute()

        self.assertEqual(AdvisoryV2.objects.count(), 6)

        expected_file = TEST_DATA / "ubuntu_osv_advisoryv2-expected.json"
        result = [adv.to_advisory_data().to_dict() for adv in AdvisoryV2.objects.all()]
        util_tests.check_results_against_json(result, expected_file)

    @patch(
        "vulnerabilities.pipelines.v2_importers.ubuntu_osv_importer.fetch_via_vcs",
        side_effect=RuntimeError("git clone exited with 128"),
    )
    def test_ubuntu_osv_importer_clone_failure_runs_on_failure_cleanly(self, mock_fetch):
        pipeline = UbuntuOSVImporterPipeline()
        pipeline.log = self.logger.write

        exitcode, output = pipeline.execute()
        log_result = self.logger.getvalue()

        mock_fetch.assert_called_once_with(pipeline.repo_url)
        self.assertEqual(exitcode, 1)
        self.assertIsNone(pipeline.vcs_response)
        self.assertIn("Failed to clone", output)
        self.assertIn("git clone exited with 128", output)
        self.assertIn("Pipeline failed", log_result)
        self.assertIn("Running [on_failure] tasks", log_result)
        self.assertIn("Completed [on_failure] tasks", log_result)

    def test_ubuntu_osv_importer_clean_downloads(self):
        pipeline = UbuntuOSVImporterPipeline()
        pipeline.log = self.logger.write

        pipeline.clean_downloads()

        mock_vcs_response = MagicMock()
        pipeline.vcs_response = mock_vcs_response
        pipeline.clean_downloads()
        mock_vcs_response.delete.assert_called_once()

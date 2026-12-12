import contextlib
import io
import json
import copy
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import lab_support
import setup_lab

SUB = "22222222-2222-4222-8222-222222222222"
TENANT = "11111111-1111-4111-8111-111111111111"
LAB = "33333333-3333-4333-8333-333333333333"


class OperatorSafetyTests(unittest.TestCase):
    def test_empty_or_mismatched_assignment_receipt_cannot_complete_setup(self):
        record = dict(id="assignment", principal_id="actor", role_definition_id="role", scope="lab")
        success = dict(id="assignment", principalId="actor", roleDefinitionId="role", scope="lab")
        setup_lab.verify_assignment(record, success)
        for row in (None, {}, *(dict(success, **{key: "other"}) for key in success)):
            with self.assertRaises(RuntimeError):
                setup_lab.verify_assignment(record, row)

    def test_unknown_is_not_an_empty_directory_lookup(self):
        setup_lab.require_no_directory_group({"value": []})
        for result in (None, {}, {"value": None}, {"value": {}}, {"value": [{}]},
                       {"value": [], "@odata.nextLink": "more"}):
            with self.assertRaises(RuntimeError):
                setup_lab.require_no_directory_group(result)

    def test_empty_foundation_requires_two_positive_absence_reads(self):
        from stormlab.core import Response
        data = self.partial_manifest()
        data.pop("actor")
        for invalid in (None, False, {}, [{}]):
            with self.assertRaises(RuntimeError):
                setup_lab.require_empty_foundation(data, invalid)
        with patch("stormlab.core.Guard.read", return_value=Response(404)) as read:
            setup_lab.require_empty_foundation(data, [])
        self.assertEqual([call.args[1].split("?")[0] for call in read.call_args_list],
                         list(setup_lab.foundation_ids(data).values()))
        for status in (0, 200, 403, 429):
            with patch("stormlab.core.Guard.read", side_effect=[Response(404), Response(status)]):
                with self.assertRaises(RuntimeError):
                    setup_lab.require_empty_foundation(data, [])

    def test_foundation_requires_all_confirmations_before_recording_stage(self):
        data = dict(self.partial_manifest(), sentinel_enabled=False)
        outputs = {k: {"value": v} for k, v in dict(setup_lab.foundation_ids(data),
                   ownershipGatePassed=True, sentinelRequested=False).items()}
        receipt = {"properties": {"provisioningState": "Succeeded", "outputs": outputs}}
        setup_lab.verify_foundation(data, receipt)
        for field in outputs:
            for wrong in (None, 1, "other"):
                changed = copy.deepcopy(receipt)
                changed["properties"]["outputs"][field]["value"] = wrong
                with self.assertRaises(RuntimeError):
                    setup_lab.verify_foundation(data, changed)

    def partial_manifest(self):
        data = json.loads((ROOT / "config/manifest.example.json").read_text())
        data["role_assignments"] = []
        data.pop("group", None)
        data.pop("owned_secret_key_id", None)
        data["actor"].pop("service_principal_object_id")
        data["stages"] = ["resource-group-created", "foundation-created", "application-created"]
        return data

    def test_partial_application_receipt_can_be_validated_without_sp(self):
        setup_lab.validate_identity_resume(self.partial_manifest())

    def test_partial_resume_rejects_later_or_inconsistent_stage(self):
        data = self.partial_manifest()
        data["stages"].append("security-group-created")
        with self.assertRaises(RuntimeError):
            setup_lab.validate_identity_resume(data)

    def test_resume_reconciles_only_sp_linked_to_recorded_owned_app(self):
        data = self.partial_manifest()
        app = {"id": data["actor"]["application_object_id"], "appId": data["actor"]["client_id"], "displayName": "storm3168-" + LAB, "tags": ["storm3168LabId=" + LAB]}
        sp = {"id": "55555555-5555-4555-8555-555555555555", "appId": app["appId"], "displayName": app["displayName"], "servicePrincipalType": "Application", "appOwnerOrganizationId": data["tenant_id"]}
        persist = Mock()
        with patch.object(setup_lab, "assert_owned"), patch.object(setup_lab, "graph_token", return_value="synthetic"), patch.object(setup_lab, "request", side_effect=[app, {"value": [sp]}]) as req:
            setup_lab.ensure_recorded_sp(data, SUB, persist)
        self.assertTrue(all(call.args[0] == "GET" for call in req.call_args_list))
        self.assertEqual(data["actor"]["service_principal_object_id"], sp["id"])
        persist.assert_called_once()

    def test_resume_does_not_adopt_wrong_app_owner_sp(self):
        data = self.partial_manifest()
        app = {"id": data["actor"]["application_object_id"], "appId": data["actor"]["client_id"], "displayName": "storm3168-" + LAB, "tags": ["storm3168LabId=" + LAB]}
        wrong = {"id": SUB, "appId": app["appId"], "displayName": app["displayName"], "servicePrincipalType": "Application", "appOwnerOrganizationId": SUB}
        with patch.object(setup_lab, "assert_owned"), patch.object(setup_lab, "graph_token", return_value="synthetic"), patch.object(setup_lab, "request", side_effect=[app, {"value": [wrong]}]) as req:
            with self.assertRaises(RuntimeError):
                setup_lab.ensure_recorded_sp(data, SUB, Mock())
        self.assertTrue(all(call.args[0] == "GET" for call in req.call_args_list))

    def test_rejects_noncanonical_subscription(self):
        with self.assertRaises(ValueError):
            lab_support.guid("../../subscriptions/prod")

    def test_private_path_cannot_escape(self):
        with self.assertRaises(ValueError):
            lab_support.private_path(str(ROOT / "private" / ".." / "config" / "manifest.json"))

    def test_context_tenant_mismatch(self):
        with patch.object(lab_support, "az", return_value={"id": SUB, "tenantId": SUB}):
            with self.assertRaisesRegex(RuntimeError, "Tenant context"):
                lab_support.assert_context(SUB, TENANT)

    def test_missing_live_ownership_tag(self):
        manifest = {"subscription_id": SUB, "tenant_id": TENANT, "lab_id": LAB, "resource_group": "nls-storm3168-12345678"}
        group = {"id": lab_support.rg_id(manifest), "tags": {"purpose": "looks-like-a-lab"}}
        with patch.object(lab_support, "assert_context"), patch.object(lab_support, "az", return_value=group):
            with self.assertRaisesRegex(RuntimeError, "ownership tag"):
                lab_support.assert_owned(manifest, SUB)

    def test_different_server_resource_identity(self):
        manifest = {"subscription_id": SUB, "tenant_id": TENANT, "lab_id": LAB, "resource_group": "nls-storm3168-12345678"}
        group = {"id": lab_support.rg_id(manifest) + "-other", "tags": {"storm3168LabId": LAB}}
        with patch.object(lab_support, "assert_context"), patch.object(lab_support, "az", return_value=group):
            with self.assertRaisesRegex(RuntimeError, "identity mismatch"):
                lab_support.assert_owned(manifest, SUB)

    def test_setup_plan_does_not_create_resources_or_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = pathlib.Path(temporary) / "manifest.json"
            argv = ["setup_lab.py", "--subscription", SUB, "--budget-usd", "10"]
            with patch.object(sys, "argv", argv), patch.object(setup_lab, "private_path", return_value=target), \
                 patch.object(setup_lab, "assert_context", return_value={"tenantId": TENANT}), \
                 patch.object(setup_lab, "az") as azure, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(setup_lab.main(), 0)
                azure.assert_not_called()
                self.assertFalse(target.exists())

    def test_setup_refuses_existing_or_unverified_group_before_manifest_write(self):
        for result in (True, None, 0, "false", [], {}):
            with self.subTest(result=result):
                self.check_group(result)

    def check_group(self, result):
        with tempfile.TemporaryDirectory() as temporary:
            target = pathlib.Path(temporary) / "manifest.json"
            argv = ["setup_lab.py", "--subscription", SUB, "--budget-usd", "10", "--execute"]
            with patch.object(sys, "argv", argv), patch.object(setup_lab, "private_path", return_value=target), \
                 patch.object(setup_lab, "assert_context", return_value={"tenantId": TENANT}), \
                 patch.object(setup_lab, "az", return_value=result) as azure, contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, "refusing adoption"):
                    setup_lab.main()
                self.assertEqual(azure.call_count, 1)
                self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()

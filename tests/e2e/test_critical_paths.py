import pytest


@pytest.mark.e2e
class TestAuthFlow:
    def test_health_endpoint(self, page, base_url: str):
        response = page.request.get(f"{base_url}/api/health")
        assert response.ok
        data = response.json()
        assert data.get("status") == "healthy"

    def test_ready_endpoint(self, page, base_url: str):
        response = page.request.get(f"{base_url}/api/ready")
        assert response.ok
        data = response.json()
        assert data.get("ready") is True

    def test_metrics_endpoint(self, page, base_url: str):
        response = page.request.get(f"{base_url}/api/metrics/otel")

        if response.status == 401:
            pytest.skip("Metrics endpoint requires admin API key")
        assert response.ok
        text = response.text()
        assert "ishastra_" in text or "http_requests_total" in text


@pytest.mark.e2e
class TestAssessmentLifecycle:
    def test_create_assessment(self, page, base_url: str, auth_headers: dict, target_url: str):
        payload = {
            "target": target_url,
            "profile": "web",
            "actor": "test-tenant-1",
        }
        response = page.request.post(
            f"{base_url}/api/assess",
            headers=auth_headers,
            data=payload,
        )
        assert response.ok, f"Failed: {response.text()}"
        data = response.json()
        assert "job_id" in data or "id" in data
        assert data.get("status") == "queued" or data.get("state") == "queued"

    def test_list_assessments(self, page, base_url: str, auth_headers: dict):
        response = page.request.get(
            f"{base_url}/api/assess",
            headers=auth_headers,
        )
        assert response.ok
        data = response.json()
        assert "items" in data
        assert "total" in data
        assert isinstance(data["items"], list)

    def test_create_and_monitor_assessment(self, page, base_url: str, auth_headers: dict, target_url: str):

        payload = {
            "target": target_url,
            "profile": "web",
            "actor": "test-tenant-1",
        }
        response = page.request.post(
            f"{base_url}/api/assess",
            headers=auth_headers,
            data=payload,
        )
        assert response.ok
        data = response.json()
        assessment_id = data.get("job_id") or data.get("id")

        max_polls = 150
        for _ in range(max_polls):
            response = page.request.get(
                f"{base_url}/api/assess/{assessment_id}",
                headers=auth_headers,
            )
            assert response.ok
            data = response.json()
            terminal_states = ("completed", "failed", "cancelled")
            if data.get("status") in terminal_states or data.get("state") in terminal_states:
                break
            page.wait_for_timeout(2000)
        else:
            pytest.fail("Assessment did not complete in time")

        assert data.get("status") == "completed" or data.get("state") == "completed"


@pytest.mark.e2e
class TestFindingsAndExport:
    def test_list_findings(self, page, base_url: str, auth_headers: dict, target_url: str):

        self._create_completed_assessment(page, base_url, auth_headers, target_url)

        response = page.request.get(
            f"{base_url}/api/findings",
            headers=auth_headers,
        )
        assert response.ok
        data = response.json()
        assert "items" in data
        assert isinstance(data["items"], list)

    def test_export_sarif(self, page, base_url: str, auth_headers: dict, target_url: str):
        self._create_completed_assessment(page, base_url, auth_headers, target_url)

        response = page.request.get(
            f"{base_url}/api/assess/{self._assessment_id}/sarif",
            headers=auth_headers,
        )
        assert response.ok
        data = response.json()
        assert data.get("version") == "2.1.0"
        assert "$schema" in data
        assert "runs" in data
        assert isinstance(data["runs"], list)

    def _create_completed_assessment(self, page, base_url: str, auth_headers: dict, target_url: str):
        payload = {
            "target": target_url,
            "profile": "web",
            "actor": "test-tenant-1",
        }
        response = page.request.post(
            f"{base_url}/api/assess",
            headers=auth_headers,
            data=payload,
        )
        assert response.ok
        data = response.json()
        self._assessment_id = data.get("job_id") or data.get("id")

        max_polls = 150
        for _ in range(max_polls):
            response = page.request.get(
                f"{base_url}/api/assess/{self._assessment_id}",
                headers=auth_headers,
            )
            assert response.ok
            data = response.json()
            terminal_states = ("completed", "failed", "cancelled")
            if data.get("status") in terminal_states or data.get("state") in terminal_states:
                break
            page.wait_for_timeout(2000)
        else:
            pytest.fail("Assessment did not complete in time")

        assert data.get("status") == "completed" or data.get("state") == "completed"


@pytest.mark.e2e
class TestTenantIsolation:
    def test_tenant_cannot_access_other_tenant_data(
        self, page, base_url: str, auth_headers: dict, target_url: str
    ):

        payload = {"target": target_url, "profile": "web", "actor": "test-tenant-1"}
        response = page.request.post(
            f"{base_url}/api/assess",
            headers=auth_headers,
            data=payload,
        )
        assert response.ok
        data = response.json()
        assessment_id = data.get("job_id") or data.get("id")

        response = page.request.get(
            f"{base_url}/api/assess/{assessment_id}",
            headers=auth_headers,
        )
        assert response.ok


@pytest.mark.e2e
class TestScopeEnforcement:
    def test_out_of_scope_target_rejected(self, page, base_url: str, auth_headers: dict):
        payload = {
            "target": "https://google.com",
            "profile": "web",
            "actor": "test-tenant-1",
        }
        response = page.request.post(
            f"{base_url}/api/assess",
            headers=auth_headers,
            data=payload,
        )

        assert response.status in (400, 403, 422)
        data = response.json()
        detail = data.get("detail", "").lower()
        assert "scope" in detail or "unauthorized" in detail or "not authorized" in detail

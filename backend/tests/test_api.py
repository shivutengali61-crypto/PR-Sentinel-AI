from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def test_root_endpoint():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["status"] == "running"


def test_health_endpoint():
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_info_endpoint():
    response = client.get("/api/info")

    assert response.status_code == 200
    assert response.json()["name"] == "PR Sentinel AI"
    assert response.json()["description"] == "AI-powered GitHub Pull Request Review Agent"
    assert response.json()["version"] == "1.0.0"

def test_review_endpoint():
    response = client.post(
        "/api/review",
        json={
            "owner": "shivutengali61-crypto",
            "repo": "PR-Sentinel-AI",
            "pull_number": 10
        }
    )

    assert response.status_code == 200
    assert response.json()["status"] == "pending_review"


def test_review_invalid_pull_number():
    response = client.post(
        "/api/review",
        json={
            "owner": "shivutengali61-crypto",
            "repo": "PR-Sentinel-AI",
            "pull_number": 0
        }
    )

    assert response.status_code == 422


def test_review_missing_fields():
    response = client.post(
        "/api/review",
        json={
            "owner": "shivutengali61-crypto"
        }
    )

    assert response.status_code == 422
def test_review_invalid_repository_name():
    response = client.post(
        "/api/review",
        json={
            "owner": "shivutengali61-crypto",
            "repo": "invalid repo!",
            "pull_number": 10
        }
    )

    assert response.status_code == 422


def test_review_invalid_owner_name():
    response = client.post(
        "/api/review",
        json={
            "owner": "invalid owner!",
            "repo": "PR-Sentinel-AI",
            "pull_number": 10
        }
    )

    assert response.status_code == 422


def test_review_missing_pull_number():
    response = client.post(
        "/api/review",
        json={
            "owner": "shivutengali61-crypto",
            "repo": "PR-Sentinel-AI"
        }
    )

    assert response.status_code == 422

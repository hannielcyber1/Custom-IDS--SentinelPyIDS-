import pytest

from tests.generate_test_pcaps import generate_pcaps


@pytest.fixture(scope="session", autouse=True)
def pcaps():
    """The captures are not committed, so build them for every test session."""
    generate_pcaps()

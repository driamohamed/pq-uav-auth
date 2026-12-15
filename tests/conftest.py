import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pq_uav_auth import keys as K  # noqa: E402


@pytest.fixture(scope="session")
def provisioned():
    return K.provision()

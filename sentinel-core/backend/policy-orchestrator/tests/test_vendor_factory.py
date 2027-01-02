"""The adapters a node never uses should cost it nothing."""

import subprocess
import sys
from pathlib import Path

from vendors import aws_security_group
from vendors.vendor_factory import VendorFactory

_SERVICE = Path(__file__).resolve().parents[1]


def test_amazon_is_not_loaded_to_say_what_there_is():
    """The health check asks for all adapters every half minute."""
    script = (
        "import sys; from vendors.vendor_factory import VendorFactory as F; "
        "found = F().get_available_vendors(); "
        "print(len(found), 'boto3' in sys.modules, 'botocore' in sys.modules)"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], cwd=_SERVICE, capture_output=True, text=True
    )
    assert done.stdout.split() == ["4", "False", "False"], done.stderr


def test_every_adapter_is_offered():
    offered = {v["type"] for v in VendorFactory().get_available_vendors()}
    assert offered == {"host", "iptables", "nftables", "aws_security_group"}


def test_amazon_is_loaded_with_the_first_connection(monkeypatch):
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setattr(aws_security_group, "ClientError", Exception)
    client = aws_security_group.AWSSecurityGroupAdapter()._get_client()
    assert client.meta.service_model.service_name == "ec2"
    assert aws_security_group.ClientError.__module__ == "botocore.exceptions"

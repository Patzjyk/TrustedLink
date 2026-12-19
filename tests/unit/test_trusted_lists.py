"""EU trusted lists (ETSI TS 119 612) with REAL data: the Estonian test list
(open-eid/test-TL, contains the Smart-ID DEMO CAs and the SK DEMO TSA) and a
REAL signature recorded from Smart-ID DEMO (tests/fixtures/smart_id_demo_ok.json).
"""
import base64
import io
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography import x509

from tools import trusted_lists as tl
from tools import verify_link

FIXTURES = Path(__file__).parents[1] / "fixtures"
MASTER = str(FIXTURES / "tl" / "tl-mp-test-EE.xml")
EE_T = str(FIXTURES / "tl" / "EE_T.xml")
SIGNER = str(Path(__file__).parents[2] / "tools" / "trust" / "open-eid-test-lotl-signer.crt")
OFFLINE = {"https://open-eid.github.io/test-TL/EE_T.xml": EE_T}


def offline(location):
    return tl.fetch(OFFLINE.get(location, location))


@pytest.fixture(scope="module")
def lists():
    return tl.load_lotl(MASTER, tl.load_certificates(SIGNER), fetcher=offline)


def demo_certificate(smart_id_demo):
    return x509.load_der_x509_certificate(base64.b64decode(smart_id_demo["session_status"]["cert"]["value"]))


def test_lotl_and_national_list_signatures_are_verified(lists):
    assert len(lists.sources) == 2
    assert all("signature verified" in source for source in lists.sources)
    types = {s.short_type for s in lists.services}
    assert {"CA/QC", "TSA/QTST", "Certstatus/OCSP/QC"} <= types


def test_real_smart_id_demo_certificate_is_issued_by_a_granted_qualified_ca(lists, smart_id_demo):
    certificate = demo_certificate(smart_id_demo)
    service = lists.find(certificate, {tl.CA_QC}, datetime(2026, 11, 4, tzinfo=timezone.utc))
    assert service is not None
    assert service.name == "TEST of SK ID Solutions EID-Q 2024E"
    assert service.territory == "EE_T"


def test_status_before_the_service_existed_is_not_granted(lists, smart_id_demo):
    assert lists.find(demo_certificate(smart_id_demo), {tl.CA_QC}, datetime(2000, 1, 1, tzinfo=timezone.utc)) is None


def test_tampered_national_list_is_rejected():
    data = Path(EE_T).read_bytes().replace(b"Svcstatus/granted", b"Svcstatus/withdrawn", 1)
    lists = tl.load_lotl(MASTER, tl.load_certificates(SIGNER),
                         fetcher=lambda loc: data if loc.endswith("EE_T.xml") else offline(loc))
    # the forged national list is not used; the (signed) LOTL itself has no services
    assert "NOT LOADED" in lists.sources[1] and len(lists.services) == 0
    national_signers = tl.pointers_of(tl.parse(Path(MASTER).read_bytes(), None)[0])[0][2]
    with pytest.raises(tl.TrustedListError):
        tl.parse(data, national_signers)


def test_lotl_signed_by_another_certificate_is_rejected(smart_id_demo):
    with pytest.raises(tl.TrustedListError):
        tl.load_lotl(MASTER, [demo_certificate(smart_id_demo)], fetcher=offline)


def test_pinned_lotl_certificate_is_required():
    with pytest.raises(tl.TrustedListError):
        tl.load_lotl(MASTER, [], fetcher=offline)


def test_independent_verifier_accepts_real_smart_id_demo_signature_via_trusted_list(lists, smart_id_demo):
    """End to end with real data: a raw (format 1) signature made by Smart-ID DEMO is
    verified and its issuer found in the signed Estonian test trusted list."""
    status = smart_id_demo["session_status"]
    evidence = {
        "format": "trustedlink-evidence/1",
        "short_code": __import__("json").loads(smart_id_demo["signed_data"])["short_code"],
        "signed_payload_b64": base64.b64encode(smart_id_demo["signed_data"].encode()).decode(),
        "signature": {"algorithm": status["signature"]["signatureAlgorithm"],
                      "parameters": status["signature"]["signatureAlgorithmParameters"],
                      "value_b64": status["signature"]["value"]},
        "certificate": {"der_b64": status["cert"]["value"]},
    }
    out = io.StringIO()
    report = verify_link.Report(out)
    verify_link.verify(evidence, report, trusted_lists=lists)
    text = out.getvalue()
    assert not report.failed, text
    assert "issuer 'TEST of SK ID Solutions EID-Q 2024E' of AS Sertifitseerimiskeskus is a qualified CA service" in text

"""EU Trusted Lists (ETSI TS 119 612) for validating TrustedLink signatures.

Under eIDAS a certificate is *qualified* only if its issuer is a qualified
trust service provider (QTSP) supervised by a Member State and listed, with
status "granted", in that Member State's Trusted List. The European
Commission publishes the List of Trusted Lists (LOTL), which points to every
national Trusted List and names the certificates allowed to sign it. So the
trust anchor is the EU's public list, not TrustedLink and not a certificate
the service ships.

Chain of trust implemented here:

    pinned LOTL signing certificate (published in the Official Journal of the EU)
      -> LOTL XML signature
         -> national TL locations + their signing certificates
            -> national TL XML signature
               -> TSP services: type (CA/QC, TSA/QTST, ...), status history, certificates

This module is standalone (stdlib, cryptography, lxml, signxml); it imports no
TrustedLink code, so both the independent verifier and the service can use it.
"""
from __future__ import annotations

import base64
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding

TL_NS = "http://uri.etsi.org/02231/v2#"
DS_NS = "http://www.w3.org/2000/09/xmldsig#"
NS = {"t": TL_NS, "ds": DS_NS}

EU_LOTL_URL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml"

SVC = "http://uri.etsi.org/TrstSvc/Svctype/"
CA_QC = SVC + "CA/QC"
TSA_QTST = SVC + "TSA/QTST"
OCSP_QC = SVC + "Certstatus/OCSP/QC"

_STATUS = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/"
_LEGACY_STATUS = "http://uri.etsi.org/TrstSvc/eSigDir-1999-93-EC-TrustedList/Svcstatus/"
# "granted" since eIDAS; before 1 July 2016 the Directive 1999/93/EC statuses applied
POSITIVE_STATUSES = {
    _STATUS + "granted",
    _LEGACY_STATUS + "accredited",
    _LEGACY_STATUS + "undersupervision",
    _LEGACY_STATUS + "supervisionincessation",
}


class TrustedListError(Exception):
    pass


@dataclass
class TrustService:
    territory: str
    provider: str
    name: str
    service_type: str
    certificates: list[x509.Certificate]
    # (status URI, starting time) newest first: current status followed by the history
    statuses: list[tuple[str, datetime]] = field(default_factory=list)

    def status_at(self, when: datetime) -> str | None:
        for status, start in self.statuses:  # newest first
            if start <= when:
                return status
        return None

    def granted_at(self, when: datetime) -> bool:
        return self.status_at(when) in POSITIVE_STATUSES

    @property
    def short_type(self) -> str:
        return self.service_type.removeprefix(SVC)


@dataclass
class TrustedLists:
    services: list[TrustService]
    sources: list[str]  # human-readable description of what was loaded and how it was verified

    def find(self, certificate: x509.Certificate, service_types: set[str], when: datetime,
             allow_self: bool = False) -> TrustService | None:
        """The service of one of *service_types* that issued *certificate* (or is it, if
        *allow_self*) and had a positive status at *when*."""
        for service in self.services:
            if service.service_type not in service_types or not service.granted_at(when):
                continue
            for identity in service.certificates:
                if allow_self and identity.public_bytes(Encoding.DER) == certificate.public_bytes(Encoding.DER):
                    return service
                if identity.subject == certificate.issuer and _issued_by(certificate, identity):
                    return service
        return None

    def anchors(self, service_types: set[str]) -> list[x509.Certificate]:
        return [c for s in self.services if s.service_type in service_types for c in s.certificates]


def _issued_by(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        child.verify_directly_issued_by(issuer)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def _time(text: str | None) -> datetime | None:
    if not text:
        return None
    return datetime.fromisoformat(text.strip().replace("Z", "+00:00")).astimezone(timezone.utc)


def _certificates(element) -> list[x509.Certificate]:
    result = []
    for node in element.iterfind(".//t:DigitalId/t:X509Certificate", NS):
        try:
            result.append(x509.load_der_x509_certificate(base64.b64decode("".join(node.text.split()))))
        except ValueError:
            continue
    return result


def _pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(Encoding.PEM).decode("ascii")


def fetch(location: str, timeout: float = 30) -> bytes:
    if "://" not in location:
        with open(location, "rb") as handle:
            return handle.read()
    request = urllib.request.Request(location, headers={"User-Agent": "trustedlink-verify/1"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def parse(xml: bytes, signer_certificates: list[x509.Certificate] | None):
    """Parse a TL/LOTL and, if signer certificates are given, verify its XML signature with one of them."""
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
    root = etree.fromstring(xml, parser=parser)
    if signer_certificates:
        from signxml import XMLVerifier
        last_error = None
        for certificate in signer_certificates:
            try:
                # enveloped XAdES: the list itself and the XAdES SignedProperties are referenced
                XMLVerifier().verify(root, x509_cert=_pem(certificate), expect_references=2)
                return root, certificate
            except Exception as error:  # noqa: BLE001 - try the next allowed certificate
                last_error = error
        raise TrustedListError(f"trusted list signature is not valid for the allowed certificates: {last_error}")
    return root, None


def services_of(root) -> list[TrustService]:
    territory = root.findtext("t:SchemeInformation/t:SchemeTerritory", namespaces=NS) or "?"
    result = []
    for provider in root.iterfind(".//t:TrustServiceProvider", NS):
        provider_name = provider.findtext("t:TSPInformation/t:TSPName/t:Name", namespaces=NS) or "?"
        for service in provider.iterfind(".//t:TSPService", NS):
            info = service.find("t:ServiceInformation", NS)
            statuses = [(info.findtext("t:ServiceStatus", namespaces=NS),
                         _time(info.findtext("t:StatusStartingTime", namespaces=NS)))]
            for history in service.iterfind("t:ServiceHistory/t:ServiceHistoryInstance", NS):
                statuses.append((history.findtext("t:ServiceStatus", namespaces=NS),
                                 _time(history.findtext("t:StatusStartingTime", namespaces=NS))))
            statuses = sorted([s for s in statuses if s[1] is not None], key=lambda s: s[1], reverse=True)
            certificates = _certificates(info.find("t:ServiceDigitalIdentity", NS))
            for history in service.iterfind("t:ServiceHistory/t:ServiceHistoryInstance", NS):
                certificates += [c for c in _certificates(history) if c not in certificates]
            result.append(TrustService(
                territory=territory, provider=provider_name,
                name=info.findtext("t:ServiceName/t:Name", namespaces=NS) or "?",
                service_type=info.findtext("t:ServiceTypeIdentifier", namespaces=NS) or "",
                certificates=certificates, statuses=statuses,
            ))
    return result


def pointers_of(root) -> list[tuple[str, str, list[x509.Certificate]]]:
    """(location, territory, signing certificates) of the XML trusted lists a LOTL points to."""
    result = []
    for pointer in root.iterfind(".//t:PointersToOtherTSL/t:OtherTSLPointer", NS):
        location = (pointer.findtext("t:TSLLocation", namespaces=NS) or "").strip()
        mime = " ".join(pointer.itertext())
        if not location.lower().endswith(".xml") and "application/vnd.etsi.tsl+xml" not in mime:
            continue  # PDF versions of the lists
        territory = ""
        for node in pointer.iter():
            if isinstance(node.tag, str) and node.tag.endswith("SchemeTerritory"):
                territory = (node.text or "").strip()
        result.append((location, territory, _certificates(pointer)))
    return result


def load_trusted_list(location: str, signer_certificates: list[x509.Certificate] | None = None) -> TrustedLists:
    root, used = parse(fetch(location), signer_certificates)
    how = f"signature verified with {used.subject.rfc4514_string()}" if used else "SIGNATURE NOT VERIFIED"
    return TrustedLists(services_of(root), [f"{location} ({how})"])


def load_lotl(location: str, lotl_signers: list[x509.Certificate], territories: set[str] | None = None,
              fetcher=fetch) -> TrustedLists:
    """Load a list of trusted lists and every national list it points to (each signature verified)."""
    if not lotl_signers:
        raise TrustedListError("a pinned LOTL signing certificate is required (see the Official Journal of the EU)")
    root, used = parse(fetcher(location), lotl_signers)
    services, sources = services_of(root), [f"{location} (LOTL, signature verified with {used.subject.rfc4514_string()})"]
    for tl_location, territory, signers in pointers_of(root):
        if territories and territory not in territories:
            continue
        if tl_location == location:
            continue
        try:
            tl_root, tl_used = parse(fetcher(tl_location), signers)
        except Exception as error:  # noqa: BLE001 - one unreachable list must not hide the others
            sources.append(f"{tl_location} ({territory}): NOT LOADED: {error}")
            continue
        services += services_of(tl_root)
        sources.append(f"{tl_location} ({territory}, signature verified with {tl_used.subject.rfc4514_string()})")
    return TrustedLists(services, sources)


def load_certificates(path: str) -> list[x509.Certificate]:
    data = fetch(path)
    if b"-----BEGIN" in data:
        return x509.load_pem_x509_certificates(data)
    return [x509.load_der_x509_certificate(data)]

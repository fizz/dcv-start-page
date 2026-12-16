"""A test identity provider: a throwaway key and certificate, metadata, signed responses.

Nothing here touches the network. Signing uses the same xmlsec1 program that the page
uses to verify.
"""

from __future__ import annotations

import base64
import datetime
import secrets
import shutil
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

IDP_ENTITY_ID = "https://portal.sso.us-east-1.amazonaws.com/saml/assertion/TEST"
IDP_SSO_URL = "https://portal.sso.us-east-1.amazonaws.com/saml/assertion/TEST"
SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
SAMLP_NS = "urn:oasis:names:tc:SAML:2.0:protocol"
EMAIL_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"


def xmlsec_binary() -> str | None:
    return shutil.which("xmlsec1")


def _iso(moment: datetime.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC).replace(microsecond=0)


@dataclass
class FakeIdp:
    key_path: Path
    cert_path: Path
    cert_b64: str

    @classmethod
    def create(cls, directory: Path) -> FakeIdp:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test idp")])
        now = _now()
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256())
        )
        directory.mkdir(parents=True, exist_ok=True)
        key_path = directory / "idp.key"
        cert_path = directory / "idp.crt"
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return cls(key_path, cert_path, base64.b64encode(cert_der).decode("ascii"))

    def metadata(self, redirect: bool = True) -> str:
        bindings = ["HTTP-POST"] + (["HTTP-Redirect"] if redirect else [])
        services = "".join(
            f'<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:{binding}" '
            f'Location="{IDP_SSO_URL}"/>'
            for binding in bindings
        )
        return (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
            f'entityID="{IDP_ENTITY_ID}">'
            '<md:IDPSSODescriptor WantAuthnRequestsSigned="false" '
            'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
            '<md:KeyDescriptor use="signing"><ds:KeyInfo '
            'xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>'
            f"{self.cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
            "</md:KeyDescriptor>"
            f"<md:NameIDFormat>{EMAIL_FORMAT}</md:NameIDFormat>"
            f"{services}</md:IDPSSODescriptor></md:EntityDescriptor>"
        )

    def response(
        self,
        *,
        in_response_to: str,
        acs_url: str,
        audience: str,
        user: str = "rod@example.com",
        attributes: dict | None = None,
        issued: datetime.datetime | None = None,
        lifetime_minutes: int = 5,
        sign: bool = True,
        sign_response: bool = False,
        sha1: bool = False,
        destination: str | None = None,
        recipient: str | None = None,
        assertion_id: str | None = None,
        session_not_on_or_after: datetime.datetime | None = None,
    ) -> str:
        """A base64 Response with one assertion. `sign` signs the assertion, `sign_response`
        the Response. RSA-SHA256 and SHA-256, or RSA-SHA1 and SHA-1 with sha1=True."""
        issued = issued or _now()
        not_before = issued - datetime.timedelta(minutes=1)
        not_after = issued + datetime.timedelta(minutes=lifetime_minutes)
        response_id = "_r" + secrets.token_hex(16)
        assertion_id = assertion_id or "_a" + secrets.token_hex(16)
        attributes = {"email": user, "name": "Rod Peace"} if attributes is None else attributes
        attribute_xml = "".join(
            f'<saml:Attribute Name="{name}" '
            'NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified">'
            f"<saml:AttributeValue>{value}</saml:AttributeValue></saml:Attribute>"
            for name, value in attributes.items()
        )
        statement = (
            f"<saml:AttributeStatement>{attribute_xml}</saml:AttributeStatement>"
            if attributes
            else ""
        )
        session_attr = (
            f' SessionNotOnOrAfter="{_iso(session_not_on_or_after)}"'
            if session_not_on_or_after
            else ""
        )
        signature = self._signature_template(assertion_id, sha1) if sign else ""
        response_signature = self._signature_template(response_id, sha1) if sign_response else ""
        assertion = (
            f'<saml:Assertion xmlns:saml="{SAML_NS}" ID="{assertion_id}" Version="2.0" '
            f'IssueInstant="{_iso(issued)}">'
            f"<saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>{signature}"
            f'<saml:Subject><saml:NameID Format="{EMAIL_FORMAT}">{user}</saml:NameID>'
            '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
            f'<saml:SubjectConfirmationData InResponseTo="{in_response_to}" '
            f'NotOnOrAfter="{_iso(not_after)}" Recipient="{recipient or acs_url}"/>'
            "</saml:SubjectConfirmation></saml:Subject>"
            f'<saml:Conditions NotBefore="{_iso(not_before)}" NotOnOrAfter="{_iso(not_after)}">'
            f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience>"
            "</saml:AudienceRestriction></saml:Conditions>"
            f'<saml:AuthnStatement AuthnInstant="{_iso(issued)}"{session_attr}>'
            "<saml:AuthnContext><saml:AuthnContextClassRef>"
            "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
            "</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"
            f"{statement}</saml:Assertion>"
        )
        document = (
            f'<samlp:Response xmlns:samlp="{SAMLP_NS}" xmlns:saml="{SAML_NS}" '
            f'ID="{response_id}" Version="2.0" IssueInstant="{_iso(issued)}" '
            f'Destination="{destination or acs_url}" InResponseTo="{in_response_to}">'
            f"<saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>{response_signature}"
            "<samlp:Status><samlp:StatusCode "
            'Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
            f"{assertion}</samlp:Response>"
        )
        if sign:
            document = self._sign(document, "Assertion", SAML_NS, assertion_id)
        if sign_response:
            document = self._sign(document, "Response", SAMLP_NS, response_id)
        return base64.b64encode(document.encode("utf-8")).decode("ascii")

    def _signature_template(self, node_id: str, sha1: bool = False) -> str:
        from saml2.sigver import pre_signature_part
        from saml2.xmldsig import DIGEST_SHA1, DIGEST_SHA256, SIG_RSA_SHA1, SIG_RSA_SHA256

        part = pre_signature_part(
            node_id,
            self.cert_b64,
            digest_alg=DIGEST_SHA1 if sha1 else DIGEST_SHA256,
            sign_alg=SIG_RSA_SHA1 if sha1 else SIG_RSA_SHA256,
        )
        return str(part).split("?>", 1)[-1]

    def _sign(self, document: str, element: str, namespace: str, node_id: str) -> str:
        from saml2.sigver import CryptoBackendXmlSec1, SecurityContext

        crypto = CryptoBackendXmlSec1(xmlsec_binary())
        context = SecurityContext(
            crypto, key_file=str(self.key_path), cert_file=str(self.cert_path)
        )
        return context.sign_statement(
            document, f"{namespace}:{element}", key_file=str(self.key_path), node_id=node_id
        )


def request_id_from(location: str) -> str:
    """The AuthnRequest ID inside an HTTP-Redirect URL."""
    import zlib

    query = parse_qs(urlsplit(location).query)
    raw = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15).decode("utf-8")
    marker = ' ID="'
    start = raw.index(marker) + len(marker)
    return raw[start : raw.index('"', start)]

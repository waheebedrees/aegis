use aegis_crypto::Role;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use time::{Duration, OffsetDateTime};

pub struct TestPki {
    ca_params: CertificateParams,
    ca_key: KeyPair,
    ca_der: Vec<u8>,
}

impl TestPki {
    pub fn new() -> Self {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();

        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name = DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Aegis test CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];

        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = ca_cert.der().to_vec();

        Self {
            ca_params,
            ca_key,
            ca_der,
        }
    }

    /// Root CA DER bytes to pass to `DerMaterials::roots_der`.
    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }

    /// Issue a leaf X.509-SVID returning `(cert_der, key_pkcs8_der)`.
    pub fn issue(&self, id: &str, role: Role) -> (Vec<u8>, Vec<u8>) {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, "workload");
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![match role {
            Role::Client => ExtendedKeyUsagePurpose::ClientAuth,
            Role::Server => ExtendedKeyUsagePurpose::ServerAuth,
        }];
        p.subject_alt_names = vec![SanType::URI(id.try_into().unwrap())];

        let now = OffsetDateTime::now_utc();
        p.not_before = now - Duration::minutes(5);
        p.not_after = now + Duration::days(30);

        let issuer = Issuer::new(self.ca_params.clone(), &self.ca_key);
        let cert = p.signed_by(&key, &issuer).unwrap();

        (cert.der().to_vec(), key.serialize_der())
    }
}

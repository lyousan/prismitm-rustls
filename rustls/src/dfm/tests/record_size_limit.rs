use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use pki_types::ServerName;

use super::support::*;
use super::*;
use crate::dfm::{
    DfmCipherSuiteEntry, DfmError, DfmExtensionTemplate, DfmNamedGroupEntry, DfmProfile,
    DfmRawExtension, DfmSessionIdMode, DfmSignatureSchemeEntry, default_provider,
};
use crate::enums::SignatureScheme;
use crate::msgs::base::Payload;
use crate::msgs::codec::Codec;
use crate::msgs::enums::{Compression, ECPointFormat, ExtensionType, NamedGroup};
use crate::msgs::handshake::{
    CertificateChain, KeyShareEntry, Random, ServerEcdhParams, ServerExtensions, ServerKeyExchange,
    ServerKeyExchangeParams, ServerKeyExchangePayload, SessionId,
};
use crate::msgs::message::PlainMessage;
use crate::tls13::key_schedule::{derive_traffic_iv, derive_traffic_key};
use crate::{CipherSuite, DigitallySignedStruct, Error, ProtocolVersion, version};

// ------------------------------------------------------------------------
// RFC 8449 RecordSizeLimit (ext 28) Tests (#16A)
// ------------------------------------------------------------------------

pub(super) fn parse_raw_tls_records(wire: &[u8]) -> Vec<(u8, u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < wire.len() {
        assert!(
            pos + 5 <= wire.len(),
            "truncated TLS record header at offset {pos}"
        );
        let typ = wire[pos];
        let ver = u16::from_be_bytes([wire[pos + 1], wire[pos + 2]]);
        let len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
        assert!(
            pos + 5 + len <= wire.len(),
            "truncated TLS record body at offset {pos} (len={len})"
        );
        out.push((typ, ver, wire[pos + 5..pos + 5 + len].to_vec()));
        pos += 5 + len;
    }
    out
}

fn tls13_aes128_gcm_key_iv(secret: &[u8]) -> (ring::aead::LessSafeKey, crate::crypto::cipher::Iv) {
    let suite = crate::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap();
    let okm = crate::crypto::tls13::OkmBlock::new(secret);
    let expander = suite
        .hkdf_provider
        .expander_for_okm(&okm);
    let key = derive_traffic_key(expander.as_ref(), suite.aead_alg);
    let iv = derive_traffic_iv(expander.as_ref());
    let aead_key = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, key.as_ref()).unwrap(),
    );
    (aead_key, iv)
}

/// Decrypts a single TLS 1.3 AES-128-GCM ciphertext payload and returns the raw
/// `TLSInnerPlaintext` BEFORE unpadding (content || ContentType || padding).
pub(super) fn tls13_decrypt_raw_inner(secret: &[u8], seq: u64, ciphertext: &[u8]) -> Vec<u8> {
    let (aead_key, iv) = tls13_aes128_gcm_key_iv(secret);
    let nonce =
        ring::aead::Nonce::assume_unique_for_key(crate::crypto::cipher::Nonce::new(&iv, seq).0);
    let aad = ring::aead::Aad::from(crate::crypto::cipher::make_tls13_aad(ciphertext.len()));
    let mut buf = ciphertext.to_vec();
    let plain = aead_key
        .open_in_place(nonce, aad, &mut buf)
        .expect("TLS 1.3 AEAD open must succeed");
    plain.to_vec()
}

/// Encrypts a synthetic TLS 1.3 AES-128-GCM record with explicit trailing zero padding
/// and returns complete wire record bytes (`5B header + ciphertext + 16B tag`).
pub(super) fn tls13_encrypt_record_with_padding(
    secret: &[u8],
    seq: u64,
    inner_typ: u8,
    content: &[u8],
    zero_padding_len: usize,
) -> Vec<u8> {
    let (aead_key, iv) = tls13_aes128_gcm_key_iv(secret);
    let mut buf = Vec::with_capacity(content.len() + 1 + zero_padding_len + 16);
    buf.extend_from_slice(content);
    buf.push(inner_typ);
    buf.resize(content.len() + 1 + zero_padding_len, 0u8);
    let total_ct_len = buf.len() + 16;
    let nonce =
        ring::aead::Nonce::assume_unique_for_key(crate::crypto::cipher::Nonce::new(&iv, seq).0);
    let aad = ring::aead::Aad::from(crate::crypto::cipher::make_tls13_aad(total_ct_len));
    aead_key
        .seal_in_place_append_tag(nonce, aad, &mut buf)
        .expect("TLS 1.3 AEAD seal must succeed");
    let mut rec = Vec::with_capacity(5 + buf.len());
    rec.push(0x17);
    ProtocolVersion::TLSv1_2.encode(&mut rec);
    (buf.len() as u16).encode(&mut rec);
    rec.extend_from_slice(&buf);
    rec
}

pub(super) fn extract_plaintext_fatal_alert(wire: &[u8]) -> Option<crate::AlertDescription> {
    for (typ, _ver, payload) in parse_raw_tls_records(wire) {
        if typ == 0x15 && payload.len() == 2 && payload[0] == 2 {
            return Some(crate::AlertDescription::from(payload[1]));
        }
    }
    None
}

pub(super) fn extract_tls13_fatal_alert(
    wire: &[u8],
    secret: &[u8],
    start_seq: u64,
) -> Option<crate::AlertDescription> {
    let mut seq = start_seq;
    for (typ, _ver, payload) in parse_raw_tls_records(wire) {
        if typ == 0x15 && payload.len() == 2 && payload[0] == 2 {
            return Some(crate::AlertDescription::from(payload[1]));
        }
        if typ == 0x17 {
            let mut inner = tls13_decrypt_raw_inner(secret, seq, &payload);
            seq += 1;
            while inner.last() == Some(&0) {
                inner.pop();
            }
            if let Some(inner_typ) = inner.pop() {
                if inner_typ == 0x15 && inner.len() == 2 && inner[0] == 2 {
                    return Some(crate::AlertDescription::from(inner[1]));
                }
            }
        }
    }
    None
}

pub(super) fn minimal_tls12_dfm_profile() -> DfmProfile {
    DfmProfile {
        session_id_mode: DfmSessionIdMode::Empty,
        cipher_suites: vec![DfmCipherSuiteEntry::Suite(
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        )],
        extensions: vec![
            DfmExtensionTemplate::ServerName,
            DfmExtensionTemplate::ExtendedMasterSecret,
            DfmExtensionTemplate::RenegotiationInfo,
            DfmExtensionTemplate::SupportedGroups(vec![DfmNamedGroupEntry::Group(
                NamedGroup::X25519,
            )]),
            DfmExtensionTemplate::EcPointFormats(vec![ECPointFormat::Uncompressed]),
            DfmExtensionTemplate::SignatureAlgorithms(vec![DfmSignatureSchemeEntry::Scheme(
                SignatureScheme::ECDSA_NISTP256_SHA256,
            )]),
        ],
    }
}

pub(super) type SyntheticTls12ServerFlight = (
    Box<dyn crate::crypto::cipher::MessageDecrypter>,
    Box<dyn crate::crypto::cipher::MessageEncrypter>,
    Vec<u8>,
);

/// Drives a full synthetic TLS 1.2 ECDHE-ECDSA-AES128-GCM-SHA256 handshake with
/// custom `ServerHello` extensions and returns the server's `(decrypter, encrypter)`
/// pair plus the client's raw wire flight emitted between `ServerHelloDone` and
/// handshake completion so callers can assert exact wire record sizes and test
/// inbound server records.
pub(super) fn drive_synthetic_tls12_handshake(
    client: &mut ClientConnection,
    sh_exts_raw: &[(u16, &[u8])],
) -> Result<SyntheticTls12ServerFlight, Error> {
    let mut ch_wire = Vec::new();
    client.write_tls(&mut ch_wire).unwrap();
    let ch = parse_raw_client_hello(&ch_wire);
    let mut ch_hs = Vec::new();
    for (typ, _, body) in parse_raw_tls_records(&ch_wire) {
        assert_eq!(typ, 0x16);
        ch_hs.extend_from_slice(&body);
    }

    let server_random = [0x44u8; 32];
    let mut exts = Vec::new();
    // Always echo ExtendedMasterSecret and RenegotiationInfo when client offered them.
    if ch
        .ext(u16::from(ExtensionType::ExtendedMasterSecret))
        .is_some()
    {
        u16::from(ExtensionType::ExtendedMasterSecret).encode(&mut exts);
        0u16.encode(&mut exts);
    }
    if ch
        .ext(u16::from(ExtensionType::RenegotiationInfo))
        .is_some()
    {
        u16::from(ExtensionType::RenegotiationInfo).encode(&mut exts);
        1u16.encode(&mut exts);
        0u8.encode(&mut exts);
    }
    for (ext_id, body) in sh_exts_raw {
        ext_id.encode(&mut exts);
        (body.len() as u16).encode(&mut exts);
        exts.extend_from_slice(body);
    }

    let mut sh_body = Vec::new();
    ProtocolVersion::TLSv1_2.encode(&mut sh_body);
    sh_body.extend_from_slice(&server_random);
    0u8.encode(&mut sh_body); // empty session_id
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.encode(&mut sh_body);
    0u8.encode(&mut sh_body); // Compression::Null
    (exts.len() as u16).encode(&mut sh_body);
    sh_body.extend_from_slice(&exts);
    let sh_hs = wrap_hs_msg(0x02, &sh_body);

    let send_plain_hs = |client: &mut ClientConnection, hs: &[u8]| -> Result<(), Error> {
        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.push(0x16);
        ProtocolVersion::TLSv1_2.encode(&mut rec);
        (hs.len() as u16).encode(&mut rec);
        rec.extend_from_slice(hs);
        client
            .read_tls(&mut rec.as_slice())
            .unwrap();
        client.process_new_packets()?;
        Ok(())
    };

    let mut transcript = Vec::new();
    transcript.extend_from_slice(&ch_hs);
    transcript.extend_from_slice(&sh_hs);
    send_plain_hs(client, &sh_hs)?;

    // Certificate
    let (certs, key_der) = ecdsa_p256_server_cert_and_key();
    let cert_chain = CertificateChain(certs);
    let mut cert_body = Vec::new();
    cert_chain.encode(&mut cert_body);
    let cert_hs = wrap_hs_msg(0x0b, &cert_body);
    transcript.extend_from_slice(&cert_hs);
    send_plain_hs(client, &cert_hs)?;

    // ServerKeyExchange (X25519 signed with ECDSA P-256)
    let server_kx = crate::crypto::ring::kx_group::X25519
        .start()
        .unwrap();
    let server_pub = server_kx.pub_key().to_vec();
    let params = ServerEcdhParams::new(&*server_kx);
    let mut params_bytes = Vec::new();
    params.encode(&mut params_bytes);

    let mut sig_input = Vec::new();
    sig_input.extend_from_slice(&ch.random);
    sig_input.extend_from_slice(&server_random);
    sig_input.extend_from_slice(&params_bytes);
    let signing_key = default_provider()
        .key_provider
        .load_private_key(key_der)
        .unwrap();
    let signer = signing_key
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .unwrap();
    let sig = signer.sign(&sig_input).unwrap();
    let ske = ServerKeyExchangePayload::Known(ServerKeyExchange {
        params: ServerKeyExchangeParams::Ecdh(params),
        dss: DigitallySignedStruct::new(SignatureScheme::ECDSA_NISTP256_SHA256, sig),
    });
    let mut ske_body = Vec::new();
    ske.encode(&mut ske_body);
    let ske_hs = wrap_hs_msg(0x0c, &ske_body);
    transcript.extend_from_slice(&ske_hs);
    send_plain_hs(client, &ske_hs)?;

    // ServerHelloDone
    let shd_hs = wrap_hs_msg(0x0e, &[]);
    transcript.extend_from_slice(&shd_hs);
    send_plain_hs(client, &shd_hs)?;

    // Collect client flight: ClientKeyExchange (plaintext HS) + CCS + Finished (encrypted HS).
    let mut client_flight = Vec::new();
    client
        .write_tls(&mut client_flight)
        .unwrap();
    let client_recs = parse_raw_tls_records(&client_flight);

    let mut cke_hs = Vec::new();
    let mut seen_ccs = false;
    let mut client_fin_ct: Option<Vec<u8>> = None;
    for (typ, _ver, body) in &client_recs {
        if !seen_ccs {
            if *typ == 0x16 {
                cke_hs.extend_from_slice(body);
            } else if *typ == 0x14 {
                seen_ccs = true;
            }
        } else if *typ == 0x16 {
            client_fin_ct = Some(body.clone());
        }
    }
    assert!(seen_ccs, "TLS 1.2 client must emit ChangeCipherSpec");
    assert_eq!(cke_hs[0], 0x10, "expected ClientKeyExchange");
    let cke_len = ((cke_hs[1] as usize) << 16) | ((cke_hs[2] as usize) << 8) | (cke_hs[3] as usize);
    let cke_body = &cke_hs[4..4 + cke_len];
    let pub_len = cke_body[0] as usize;
    let client_pub = &cke_body[1..1 + pub_len];
    transcript.extend_from_slice(&cke_hs);

    let crate::SupportedCipherSuite::Tls12(suite) =
        crate::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    else {
        unreachable!("expected TLS 1.2 suite");
    };
    let ems_seed = ch
        .ext(u16::from(ExtensionType::ExtendedMasterSecret))
        .map(|_| {
            suite
                .common
                .hash_provider
                .hash(&transcript)
        });
    let randoms = crate::conn::ConnectionRandoms {
        client: ch.random,
        server: server_random,
    };
    let secrets = crate::tls12::ConnectionSecrets::from_key_exchange(
        server_kx, client_pub, ems_seed, randoms, suite,
    )
    .expect("TLS 1.2 ConnectionSecrets must succeed");
    let (mut srv_dec, mut srv_enc) = secrets.make_cipher_pair(crate::Side::Server);

    // Decrypt client Finished (seq 0) and include in transcript.
    let mut fin_ct = client_fin_ct.expect("client must send encrypted Finished");
    let fin_plain = srv_dec
        .decrypt(
            crate::crypto::cipher::InboundOpaqueMessage::new(
                crate::ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                &mut fin_ct,
            ),
            0,
        )
        .expect("decrypt client TLS 1.2 Finished");
    let expected_cfin = secrets.client_verify_data(
        &suite
            .common
            .hash_provider
            .hash(&transcript),
    );
    assert_eq!(
        fin_plain.payload,
        wrap_hs_msg(0x14, &expected_cfin).as_slice()
    );
    transcript.extend_from_slice(fin_plain.payload);

    // Send server CCS + encrypted Finished (seq 0).
    let ccs_rec = [0x14u8, 0x03, 0x03, 0x00, 0x01, 0x01];
    client
        .read_tls(&mut ccs_rec.as_slice())
        .unwrap();
    client.process_new_packets()?;

    let sfin_verify = secrets.server_verify_data(
        &suite
            .common
            .hash_provider
            .hash(&transcript),
    );
    let sfin_hs = wrap_hs_msg(0x14, &sfin_verify);
    let sfin_enc = srv_enc
        .encrypt(
            PlainMessage {
                typ: crate::ContentType::Handshake,
                version: ProtocolVersion::TLSv1_2,
                payload: Payload::new(sfin_hs),
            }
            .borrow_outbound(),
            0,
        )
        .unwrap();
    client
        .read_tls(&mut sfin_enc.encode().as_slice())
        .unwrap();
    client.process_new_packets()?;

    assert!(
        !client.is_handshaking(),
        "TLS 1.2 client must complete handshake"
    );
    let _ = server_pub;
    Ok((srv_dec, srv_enc, client_flight))
}

#[test]
fn rsl_profile_validation_and_client_hello_wire_emission() {
    // 1. Valid values emit ext 28 with exact 2-byte big-endian u16 in exact template position.
    for (limit, expected_bytes) in [
        (64u16, [0x00u8, 0x40]),
        (512, [0x02, 0x00]),
        (4096, [0x10, 0x00]),
        (16384, [0x40, 0x00]),
        (16385, [0x40, 0x01]),
    ] {
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .insert(2, DfmExtensionTemplate::RecordSizeLimit(limit));
        let cfg =
            make_dfm_client_config(default_provider(), crate::DEFAULT_VERSIONS, p, Vec::new());
        let mut client =
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        assert_eq!(ch.extension_types()[2], 28);
        assert_eq!(ch.ext(28), Some(expected_bytes.as_slice()));
    }

    // 2. Dual-version (TLS 1.3 + TLS 1.2) profile accepts 16385 per RFC 8449 §4 (Firefox behavior).
    {
        let mut p = chrome_159_synthetic_profile();
        p.extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(16385));
        let cfg = make_dfm_client_config(
            default_provider(),
            crate::DEFAULT_VERSIONS,
            p,
            vec![b"h2".to_vec()],
        );
        let mut client =
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        assert_eq!(ch.ext(28), Some(&[0x40u8, 0x01][..]));
    }

    // 3. Pure TLS 1.2 profile accepts 64..=16384 and rejects 16385 (> 2^14).
    {
        let mut p_ok = minimal_tls12_dfm_profile();
        p_ok.extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(16384));
        let cfg_ok =
            make_dfm_client_config(default_provider(), &[&version::TLS12], p_ok, Vec::new());
        let mut c =
            ClientConnection::new(cfg_ok, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut ch_wire = Vec::new();
        c.write_tls(&mut ch_wire).unwrap();
        assert_eq!(
            parse_raw_client_hello(&ch_wire).ext(28),
            Some(&[0x40u8, 0x00][..])
        );

        let mut p_bad = minimal_tls12_dfm_profile();
        p_bad
            .extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(16385));
        let cfg_bad =
            make_dfm_client_config(default_provider(), &[&version::TLS12], p_bad, Vec::new());
        assert_eq!(
            ClientConnection::new(cfg_bad, ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::InvalidProfile(
                "record_size_limit exceeds protocol version maximum"
            )))
        );
    }

    // 4. Values < 64 (0, 63) and > 16385 (16386, 20000) fail before sending bytes.
    for bad_small in [0u16, 1, 63] {
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(bad_small));
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());
        assert_eq!(
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::InvalidProfile(
                "record_size_limit < 64"
            )))
        );
    }
    for bad_large in [16386u16, 20000, u16::MAX] {
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(bad_large));
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p, Vec::new());
        assert_eq!(
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::InvalidProfile(
                "record_size_limit exceeds protocol version maximum"
            )))
        );
    }

    // 5. Duplicate RecordSizeLimit and Raw passthrough for ext 28 / deferred ext 34 rejected.
    {
        let mut p_dup = minimal_tls13_dfm_profile();
        p_dup
            .extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(512));
        p_dup
            .extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(4096));
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p_dup, Vec::new());
        assert_eq!(
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::DuplicateExtension(28)))
        );
    }
    for forbidden_raw in [28u16, 34u16] {
        let mut p_raw = minimal_tls13_dfm_profile();
        p_raw
            .extensions
            .push(DfmExtensionTemplate::Raw(DfmRawExtension {
                typ: forbidden_raw,
                payload: vec![0x00, 0x40],
            }));
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS13], p_raw, Vec::new());
        assert_eq!(
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).err(),
            Some(Error::Dfm(DfmError::RawExtensionDisallowed {
                typ: forbidden_raw
            }))
        );
    }
}

#[test]
fn rsl_tls13_negotiation_wire_fragmentation_and_client_handshake_flight() {
    // 1. Negotiate 64 / 512 / 4096 / 16385 / 20000 (clamped to 16385) and verify wire-level
    //    ciphertext length, pre-unpadding TLSInnerPlaintext length, and exact content length!
    for (peer_limit, expected_effective) in [
        (64u16, 64usize),
        (512, 512),
        (4096, 4096),
        (16385, 16385),
        (20000, 16385),
    ] {
        let expected_max_content = expected_effective - 1;
        let key_log = Arc::new(CaptureKeyLog::default());
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(16385));
        let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth();
        cfg.key_log = key_log.clone();
        cfg.dfm_profile = Some(Arc::new(p));

        let mut client =
            ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let peer_body = peer_limit.to_be_bytes();
        drive_synthetic_tls13_flight_to_finished(
            &mut client,
            &key_log,
            &[(28, &peer_body[..])],
            SyntheticCertFlight::Plain,
        )
        .expect("TLS 1.3 RSL handshake must succeed");

        // Drain client Finished flight first and check handshake record size too.
        let mut fin_wire = Vec::new();
        client.write_tls(&mut fin_wire).unwrap();
        let client_hs_secret = key_log
            .client_hs_secret
            .lock()
            .unwrap()
            .clone()
            .expect("client HS secret logged");
        let mut hs_seq = 0u64;
        for (typ, _ver, payload) in parse_raw_tls_records(&fin_wire) {
            if typ == 0x17 {
                assert!(payload.len() <= expected_effective + 16);
                let inner = tls13_decrypt_raw_inner(&client_hs_secret, hs_seq, &payload);
                hs_seq += 1;
                assert!(
                    inner.len() <= expected_effective,
                    "client HS inner plaintext {} > {expected_effective}",
                    inner.len()
                );
            }
        }
        assert!(hs_seq >= 1, "client must have emitted encrypted Finished");

        // Send multi-record application payload so we hit the exact full-fragment boundary.
        let payload_len = (expected_max_content * 2) + 17;
        let app_payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        let mut app_wire = Vec::new();
        let mut written = 0usize;
        while written < app_payload.len() {
            let n = Write::write(&mut client.writer(), &app_payload[written..]).unwrap();
            assert!(n > 0);
            written += n;
            client.write_tls(&mut app_wire).unwrap();
        }

        let client_app_secret = key_log
            .client_app_secret
            .lock()
            .unwrap()
            .clone()
            .expect("client app secret logged");
        let app_recs = parse_raw_tls_records(&app_wire);
        assert!(
            app_recs.len() >= 3,
            "expected >= 3 records for peer_limit={peer_limit}, got {}",
            app_recs.len()
        );

        let mut reassembled = Vec::new();
        let mut max_observed_content = 0usize;
        let mut max_observed_inner = 0usize;

        for (app_seq, (typ, _ver, ct)) in app_recs.into_iter().enumerate() {
            assert_eq!(typ, 0x17);
            assert!(
                ct.len() <= expected_effective + 16,
                "peer_limit={peer_limit}: wire ciphertext len {} > {}",
                ct.len(),
                expected_effective + 16
            );
            let inner = tls13_decrypt_raw_inner(&client_app_secret, app_seq as u64, &ct);
            assert!(
                inner.len() <= expected_effective,
                "peer_limit={peer_limit}: TLSInnerPlaintext len {} > {expected_effective}",
                inner.len()
            );
            assert_eq!(
                *inner.last().unwrap(),
                0x17,
                "inner ContentType must be ApplicationData"
            );
            let content = &inner[..inner.len() - 1];
            assert!(
                content.len() <= expected_max_content,
                "peer_limit={peer_limit}: content len {} > {expected_max_content}",
                content.len()
            );
            max_observed_inner = max_observed_inner.max(inner.len());
            max_observed_content = max_observed_content.max(content.len());
            reassembled.extend_from_slice(content);
        }

        // Prove exact arithmetic (not off by 1, not over-subtracting header/tag):
        assert_eq!(
            max_observed_content, expected_max_content,
            "peer_limit={peer_limit}: full fragment must hit exact {expected_max_content} B content"
        );
        assert_eq!(
            max_observed_inner, expected_effective,
            "peer_limit={peer_limit}: full fragment must hit exact {expected_effective} B TLSInnerPlaintext"
        );
        assert_eq!(reassembled, app_payload);
    }

    // 2. Verify timing: immediately after TLS 1.3 EE (L=64), a multi-record client
    //    Certificate + CertificateVerify + Finished handshake flight strictly obeys <= 63 B content!
    {
        let key_log = Arc::new(CaptureKeyLog::default());
        let (client_certs, client_key) = ecdsa_p256_server_cert_and_key();
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(16385));
        let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(ecdsa_p256_roots())
            .with_client_auth_cert(client_certs, client_key)
            .unwrap();
        cfg.key_log = key_log.clone();
        cfg.dfm_profile = Some(Arc::new(p));

        let mut client =
            ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        let mut ch_hs = Vec::new();
        for (typ, _, body) in parse_raw_tls_records(&ch_wire) {
            assert_eq!(typ, 0x16);
            ch_hs.extend_from_slice(&body);
        }

        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x51; 32]),
                    compression_method: Compression::Null,
                    cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::read_bytes(&{
                        let mut v = vec![ch.session_id.len() as u8];
                        v.extend_from_slice(&ch.session_id);
                        v
                    })
                    .unwrap(),
                    extensions: Box::new(ServerExtensions {
                        selected_version: Some(ProtocolVersion::TLSv1_3),
                        key_share: Some(KeyShareEntry::new(NamedGroup::X25519, &[0x55; 32][..])),
                        ..ServerExtensions::default()
                    }),
                }),
            )),
        };
        let sh_wire = sh.into_wire_bytes();
        let sh_rec_len = u16::from_be_bytes([sh_wire[3], sh_wire[4]]) as usize;
        let sh_hs = sh_wire[5..5 + sh_rec_len].to_vec();
        client
            .read_tls(&mut sh_wire.as_slice())
            .unwrap();
        client.process_new_packets().unwrap();

        let srv_hs_secret = key_log
            .server_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let suite = crate::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap();
        let okm = crate::crypto::tls13::OkmBlock::new(&srv_hs_secret);
        let expander = suite
            .hkdf_provider
            .expander_for_okm(&okm);
        let mut srv_seq = 0u64;
        let mut send_hs = |client: &mut ClientConnection, hs: Vec<u8>| {
            let rec = tls13_encrypt_record_with_padding(&srv_hs_secret, srv_seq, 0x16, &hs, 0);
            srv_seq += 1;
            client
                .read_tls(&mut rec.as_slice())
                .unwrap();
            client.process_new_packets().unwrap();
        };

        let mut transcript = Vec::new();
        transcript.extend_from_slice(&ch_hs);
        transcript.extend_from_slice(&sh_hs);

        // EE echoing RecordSizeLimit(64)
        let ee_hs = encode_raw_ee_hs(&[(28, &64u16.to_be_bytes())]);
        transcript.extend_from_slice(&ee_hs);
        send_hs(&mut client, ee_hs);

        // CertificateRequest (empty context + signature_algorithms=[ECDSA_NISTP256_SHA256])
        let mut cr_body = vec![0u8]; // context len 0
        let mut cr_exts = Vec::new();
        u16::from(ExtensionType::SignatureAlgorithms).encode(&mut cr_exts);
        4u16.encode(&mut cr_exts);
        2u16.encode(&mut cr_exts);
        SignatureScheme::ECDSA_NISTP256_SHA256.encode(&mut cr_exts);
        (cr_exts.len() as u16).encode(&mut cr_body);
        cr_body.extend_from_slice(&cr_exts);
        let cr_hs = wrap_hs_msg(0x0d, &cr_body);
        transcript.extend_from_slice(&cr_hs);
        send_hs(&mut client, cr_hs);

        // Server Certificate + CertificateVerify + Finished
        let (certs, key_der) = ecdsa_p256_server_cert_and_key();
        let cert_payload =
            crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), None).get_encoding();
        let cert_hs = wrap_hs_msg(0x0b, &cert_payload);
        transcript.extend_from_slice(&cert_hs);
        send_hs(&mut client, cert_hs);

        let signing_key = default_provider()
            .key_provider
            .load_private_key(key_der)
            .unwrap();
        let signer = signing_key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        let cv_hash = suite
            .common
            .hash_provider
            .hash(&transcript);
        let sig = signer
            .sign(crate::tls13::construct_server_verify_message(&cv_hash).as_ref())
            .unwrap();
        let mut cv_body = Vec::new();
        SignatureScheme::ECDSA_NISTP256_SHA256.encode(&mut cv_body);
        (sig.len() as u16).encode(&mut cv_body);
        cv_body.extend_from_slice(&sig);
        let cv_hs = wrap_hs_msg(0x0f, &cv_body);
        transcript.extend_from_slice(&cv_hs);
        send_hs(&mut client, cv_hs);

        let fin_hash = suite
            .common
            .hash_provider
            .hash(&transcript);
        let fin_key = crate::tls13::key_schedule::hkdf_expand_label_block(
            expander.as_ref(),
            b"finished",
            &[],
        );
        let verify_data = suite
            .hkdf_provider
            .hmac_sign(&fin_key, fin_hash.as_ref());
        let fin_hs = wrap_hs_msg(0x14, verify_data.as_ref());
        send_hs(&mut client, fin_hs);

        let mut client_hs_wire = Vec::new();
        client
            .write_tls(&mut client_hs_wire)
            .unwrap();
        let client_hs_secret = key_log
            .client_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let mut cseq = 0u64;
        let mut max_hs_content = 0usize;
        for (typ, _ver, ct) in parse_raw_tls_records(&client_hs_wire) {
            if typ == 0x17 {
                assert!(ct.len() <= 64 + 16);
                let inner = tls13_decrypt_raw_inner(&client_hs_secret, cseq, &ct);
                cseq += 1;
                assert!(inner.len() <= 64);
                assert_eq!(*inner.last().unwrap(), 0x16);
                max_hs_content = max_hs_content.max(inner.len() - 1);
            }
        }
        assert!(
            cseq >= 5,
            "client Certificate+CV+Finished flight under L=64 must span multiple <=63B records, got {cseq}"
        );
        assert_eq!(
            max_hs_content, 63,
            "client handshake flight must hit exact 63 B content limit under L=64"
        );
    }
}

#[test]
fn rsl_tls12_negotiation_wire_fragmentation() {
    for (offer_tls13_too, offered_limit, peer_limit, expected_effective) in [
        (false, 16384u16, 64u16, 64usize),
        (false, 16384, 512, 512),
        (false, 16384, 16384, 16384),
        (false, 16384, 20000, 16384),
        // Dual-version CH offering 16385, server picks TLS 1.2 and echoes 20000 -> clamped 16384.
        (true, 16385, 20000, 16384),
    ] {
        let mut p = if offer_tls13_too {
            let mut p = chrome_159_synthetic_profile();
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(offered_limit));
            p
        } else {
            let mut p = minimal_tls12_dfm_profile();
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(offered_limit));
            p
        };
        // Ensure no unexpected ALPN requirements for synthetic TLS 1.2 server.
        p.extensions
            .retain(|e| !matches!(e, DfmExtensionTemplate::Alpn));

        let versions = if offer_tls13_too {
            crate::DEFAULT_VERSIONS
        } else {
            &[&version::TLS12][..]
        };
        let cfg = make_dfm_client_config(default_provider(), versions, p, Vec::new());
        let mut client =
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();

        let peer_body = peer_limit.to_be_bytes();
        let (mut srv_dec, _srv_enc, client_flight) =
            drive_synthetic_tls12_handshake(&mut client, &[(28, &peer_body[..])])
                .expect("TLS 1.2 RSL handshake must succeed");

        // Check handshake flight records emitted right after ServerHello obey <= expected_effective.
        for (typ, _ver, body) in parse_raw_tls_records(&client_flight) {
            if typ == 0x16 {
                // Plaintext CKE <= expected_effective; encrypted Finished <= expected_effective + 24.
                assert!(body.len() <= expected_effective + 24);
            }
        }

        // Write multi-record ApplicationData and verify wire + decrypted lengths.
        let payload_len = (expected_effective * 2) + 19;
        let app_payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 17 + 3) & 0xff) as u8)
            .collect();
        let mut app_wire = Vec::new();
        let mut written = 0usize;
        while written < app_payload.len() {
            let n = Write::write(&mut client.writer(), &app_payload[written..]).unwrap();
            assert!(n > 0);
            written += n;
            client.write_tls(&mut app_wire).unwrap();
        }

        let recs = parse_raw_tls_records(&app_wire);
        assert!(
            recs.len() >= 3,
            "TLS 1.2 peer_limit={peer_limit}: expected >= 3 app records, got {}",
            recs.len()
        );
        let mut reassembled = Vec::new();
        let mut max_plain_len = 0usize;
        for (seq, (typ, _ver, mut ct)) in (1u64..).zip(recs) {
            assert_eq!(typ, 0x17);
            // TLS 1.2 AES-128-GCM overhead = 8B explicit nonce + 16B tag = 24B.
            assert!(
                ct.len() <= expected_effective + 24,
                "TLS 1.2 peer_limit={peer_limit}: ciphertext len {} > {}",
                ct.len(),
                expected_effective + 24
            );
            let plain = srv_dec
                .decrypt(
                    crate::crypto::cipher::InboundOpaqueMessage::new(
                        crate::ContentType::ApplicationData,
                        ProtocolVersion::TLSv1_2,
                        &mut ct,
                    ),
                    seq,
                )
                .expect("decrypt TLS 1.2 client app data");
            assert!(
                plain.payload.len() <= expected_effective,
                "TLS 1.2 peer_limit={peer_limit}: plaintext {} > {expected_effective}",
                plain.payload.len()
            );
            max_plain_len = max_plain_len.max(plain.payload.len());
            reassembled.extend_from_slice(plain.payload);
        }
        assert_eq!(
            max_plain_len, expected_effective,
            "TLS 1.2 peer_limit={peer_limit}: full fragment must hit exact {expected_effective} B"
        );
        assert_eq!(reassembled, app_payload);
    }
}

#[test]
fn rsl_no_server_echo_completes_with_default_limits() {
    // Real rustls::ServerConnection does not echo ext 28. Even when client offers
    // RecordSizeLimit(512), handshake MUST succeed, server records > 512 B MUST be
    // accepted (extension not negotiated), and client outbound records keep 16384 B ceiling.
    for (is_tls13, versions) in [
        (true, &[&version::TLS13][..]),
        (false, &[&version::TLS12][..]),
    ] {
        let mut p = if is_tls13 {
            minimal_tls13_dfm_profile()
        } else {
            minimal_tls12_dfm_profile()
        };
        p.extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(512));
        let client_cfg = make_dfm_client_config(default_provider(), versions, p, Vec::new());
        let mut client =
            ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut server =
            ServerConnection::new(make_server_config(default_provider(), versions)).unwrap();

        complete_handshake(&mut client, &mut server)
            .expect("handshake without server ext 28 echo must succeed");

        // Server sends 2048 B (> client's un-negotiated 512 offer) -> accepted!
        let srv_payload = vec![0xabu8; 2048];
        Write::write_all(&mut server.writer(), &srv_payload).unwrap();
        let mut wire = Vec::new();
        server.write_tls(&mut wire).unwrap();
        client
            .read_tls(&mut wire.as_slice())
            .unwrap();
        client
            .process_new_packets()
            .expect("un-negotiated RSL must NOT trigger record_overflow");
        let mut got = vec![0u8; srv_payload.len()];
        Read::read_exact(&mut client.reader(), &mut got).unwrap();
        assert_eq!(got, srv_payload);

        // Client sends 4096 B -> emitted as a single record (default 16384 ceiling, not 512).
        let cli_payload = vec![0xcdu8; 4096];
        Write::write_all(&mut client.writer(), &cli_payload).unwrap();
        let mut cli_wire = Vec::new();
        client.write_tls(&mut cli_wire).unwrap();
        let recs = parse_raw_tls_records(&cli_wire);
        assert_eq!(
            recs.len(),
            1,
            "without server ext 28 echo, client must keep default 16384 B fragment ceiling"
        );
    }
}

#[test]
fn rsl_interacts_with_client_config_max_fragment_size_using_min() {
    // Case A: ClientConfig::max_fragment_size = Some(48) -> 43 B payload (< peer RSL 512).
    // Case B: ClientConfig::max_fragment_size = Some(200) -> 195 B payload (> peer RSL 64).
    for (cfg_mfs, peer_rsl, expected_tls13_content, expected_tls12_content) in [
        (Some(48usize), 512u16, 43usize, 43usize),
        (Some(200usize), 64u16, 63usize, 64usize),
    ] {
        // TLS 1.3
        {
            let key_log = Arc::new(CaptureKeyLog::default());
            let mut p = minimal_tls13_dfm_profile();
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(16385));
            let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_root_certificates(ecdsa_p256_roots())
                .with_no_client_auth();
            cfg.max_fragment_size = cfg_mfs;
            cfg.key_log = key_log.clone();
            cfg.dfm_profile = Some(Arc::new(p));
            let mut client =
                ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let peer_body = peer_rsl.to_be_bytes();
            drive_synthetic_tls13_flight_to_finished(
                &mut client,
                &key_log,
                &[(28, &peer_body[..])],
                SyntheticCertFlight::Plain,
            )
            .unwrap();
            let mut drain = Vec::new();
            client.write_tls(&mut drain).unwrap();

            let data = vec![0x5au8; 250];
            Write::write_all(&mut client.writer(), &data).unwrap();
            let mut app_wire = Vec::new();
            client.write_tls(&mut app_wire).unwrap();

            let app_secret = key_log
                .client_app_secret
                .lock()
                .unwrap()
                .clone()
                .unwrap();
            let mut max_content = 0usize;
            for (seq, (typ, _, ct)) in parse_raw_tls_records(&app_wire)
                .into_iter()
                .enumerate()
            {
                assert_eq!(typ, 0x17);
                let inner = tls13_decrypt_raw_inner(&app_secret, seq as u64, &ct);
                let content_len = inner.len() - 1;
                assert!(content_len <= expected_tls13_content);
                max_content = max_content.max(content_len);
            }
            assert_eq!(max_content, expected_tls13_content);
        }

        // TLS 1.2
        {
            let mut p = minimal_tls12_dfm_profile();
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(16384));
            let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
                .with_protocol_versions(&[&version::TLS12])
                .unwrap()
                .with_root_certificates(ecdsa_p256_roots())
                .with_no_client_auth();
            cfg.max_fragment_size = cfg_mfs;
            cfg.dfm_profile = Some(Arc::new(p));
            let mut client =
                ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let peer_body = peer_rsl.to_be_bytes();
            let (mut srv_dec, _, _) =
                drive_synthetic_tls12_handshake(&mut client, &[(28, &peer_body[..])]).unwrap();

            let data = vec![0x5bu8; 250];
            Write::write_all(&mut client.writer(), &data).unwrap();
            let mut app_wire = Vec::new();
            client.write_tls(&mut app_wire).unwrap();

            let mut max_content = 0usize;
            for (idx, (typ, _, mut ct)) in parse_raw_tls_records(&app_wire)
                .into_iter()
                .enumerate()
            {
                assert_eq!(typ, 0x17);
                let plain = srv_dec
                    .decrypt(
                        crate::crypto::cipher::InboundOpaqueMessage::new(
                            crate::ContentType::ApplicationData,
                            ProtocolVersion::TLSv1_2,
                            &mut ct,
                        ),
                        (idx + 1) as u64,
                    )
                    .unwrap();
                assert!(plain.payload.len() <= expected_tls12_content);
                max_content = max_content.max(plain.payload.len());
            }
            assert_eq!(max_content, expected_tls12_content);
        }
    }
}

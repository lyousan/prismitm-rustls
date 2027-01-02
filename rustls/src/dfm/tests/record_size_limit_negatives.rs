use super::record_size_limit::{
    drive_synthetic_tls12_handshake, extract_plaintext_fatal_alert, extract_tls13_fatal_alert,
    minimal_tls12_dfm_profile, parse_raw_tls_records, tls13_encrypt_record_with_padding,
};
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use pki_types::ServerName;

use super::support::*;
use super::*;
use crate::dfm::{DfmError, DfmExtensionTemplate, default_provider};
use crate::enums::SignatureScheme;
use crate::msgs::base::Payload;
use crate::msgs::codec::Codec;
use crate::msgs::enums::{Compression, ExtensionType, NamedGroup};
use crate::msgs::handshake::{KeyShareEntry, Random, ServerExtensions, SessionId};
use crate::msgs::message::PlainMessage;
use crate::{CipherSuite, Error, PeerMisbehaved, ProtocolVersion, version};

#[test]
fn rsl_negatives_malformed_out_of_range_misplaced_unsolicited_duplicate_and_ext34() {
    let make_tls13_client = |offer_rsl: bool| {
        let key_log = Arc::new(CaptureKeyLog::default());
        let mut p = minimal_tls13_dfm_profile();
        if offer_rsl {
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(16385));
        }
        let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(ecdsa_p256_roots())
            .with_no_client_auth();
        cfg.key_log = key_log.clone();
        cfg.dfm_profile = Some(Arc::new(p));
        let client =
            ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap())
                .unwrap();
        (client, key_log)
    };

    let make_tls12_client = |offer_rsl: bool| {
        let mut p = minimal_tls12_dfm_profile();
        if offer_rsl {
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(16384));
        }
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS12], p, Vec::new());
        ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap()
    };

    // 1. Out-of-range (< 64: 0 and 63) -> DfmError::InvalidRecordSizeLimit + fatal illegal_parameter!
    for bad_val in [0u16, 63u16] {
        let body = bad_val.to_be_bytes();
        // TLS 1.3 EE
        let (mut c13, kl13) = make_tls13_client(true);
        let res13 = drive_synthetic_tls13_flight_to_finished(
            &mut c13,
            &kl13,
            &[(28, &body[..])],
            SyntheticCertFlight::Plain,
        );
        assert_eq!(
            res13,
            Err(Error::Dfm(DfmError::InvalidRecordSizeLimit(bad_val)))
        );
        let mut alert_wire = Vec::new();
        c13.write_tls(&mut alert_wire).unwrap();
        let cli_hs = kl13
            .client_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_eq!(
            extract_tls13_fatal_alert(&alert_wire, &cli_hs, 0),
            Some(crate::AlertDescription::IllegalParameter)
        );

        // TLS 1.2 SH
        let mut c12 = make_tls12_client(true);
        let res12 = drive_synthetic_tls12_handshake(&mut c12, &[(28, &body[..])]);
        assert_eq!(
            res12.err(),
            Some(Error::Dfm(DfmError::InvalidRecordSizeLimit(bad_val)))
        );
        let mut alert12 = Vec::new();
        c12.write_tls(&mut alert12).unwrap();
        assert_eq!(
            extract_plaintext_fatal_alert(&alert12),
            Some(crate::AlertDescription::IllegalParameter)
        );
    }

    // 2. Malformed payload length != 2 (0B, 1B, 3B) -> InvalidMessage + fatal decode_error!
    for bad_body in [&[][..], &[0x40][..], &[0x00, 0x40, 0x01][..]] {
        // TLS 1.3 EE
        let (mut c13, kl13) = make_tls13_client(true);
        let res13 = drive_synthetic_tls13_flight_to_finished(
            &mut c13,
            &kl13,
            &[(28, bad_body)],
            SyntheticCertFlight::Plain,
        );
        assert!(
            matches!(res13, Err(Error::InvalidMessage(_))),
            "TLS 1.3 EE malformed len={} must fail decode, got {res13:?}",
            bad_body.len()
        );
        let mut alert_wire = Vec::new();
        c13.write_tls(&mut alert_wire).unwrap();
        let cli_hs = kl13
            .client_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_eq!(
            extract_tls13_fatal_alert(&alert_wire, &cli_hs, 0),
            Some(crate::AlertDescription::DecodeError)
        );

        // TLS 1.2 SH
        let mut c12 = make_tls12_client(true);
        let res12 = drive_synthetic_tls12_handshake(&mut c12, &[(28, bad_body)]);
        assert!(
            matches!(res12.err(), Some(Error::InvalidMessage(_))),
            "TLS 1.2 SH malformed len={} must fail decode",
            bad_body.len()
        );
        let mut alert12 = Vec::new();
        c12.write_tls(&mut alert12).unwrap();
        assert_eq!(
            extract_plaintext_fatal_alert(&alert12),
            Some(crate::AlertDescription::DecodeError)
        );
    }

    // 3. Duplicate ext 28 -> InvalidMessage::DuplicateExtension(28) + fatal illegal_parameter!
    {
        let b = 512u16.to_be_bytes();
        let (mut c13, kl13) = make_tls13_client(true);
        let res13 = drive_synthetic_tls13_flight_to_finished(
            &mut c13,
            &kl13,
            &[(28, &b[..]), (28, &b[..])],
            SyntheticCertFlight::Plain,
        );
        assert_eq!(
            res13,
            Err(Error::InvalidMessage(
                crate::InvalidMessage::DuplicateExtension(28)
            ))
        );
        let mut alert_wire = Vec::new();
        c13.write_tls(&mut alert_wire).unwrap();
        let cli_hs = kl13
            .client_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_eq!(
            extract_tls13_fatal_alert(&alert_wire, &cli_hs, 0),
            Some(crate::AlertDescription::IllegalParameter)
        );

        let mut c12 = make_tls12_client(true);
        let res12 = drive_synthetic_tls12_handshake(&mut c12, &[(28, &b[..]), (28, &b[..])]);
        assert_eq!(
            res12.err(),
            Some(Error::InvalidMessage(
                crate::InvalidMessage::DuplicateExtension(28)
            ))
        );
        let mut alert12 = Vec::new();
        c12.write_tls(&mut alert12).unwrap();
        assert_eq!(
            extract_plaintext_fatal_alert(&alert12),
            Some(crate::AlertDescription::IllegalParameter)
        );
    }

    // 4. Misplaced TLS 1.3 ServerHello echoing ext 28 when offered in CH -> UnexpectedCleartextExtension + fatal illegal_parameter!
    {
        let (mut c13, _) = make_tls13_client(true);
        let mut ch_wire = Vec::new();
        c13.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        let raw_sh = build_raw_server_hello_with_extra_ext(
            &ch.session_id,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            true,
            Some((NamedGroup::X25519, &[0x77; 32])),
            28,
            &512u16.to_be_bytes(),
        );
        c13.read_tls(&mut raw_sh.as_slice())
            .unwrap();
        assert_eq!(
            c13.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnexpectedCleartextExtension
            ))
        );
        let mut alert_wire = Vec::new();
        c13.write_tls(&mut alert_wire).unwrap();
        assert_eq!(
            extract_plaintext_fatal_alert(&alert_wire),
            Some(crate::AlertDescription::IllegalParameter)
        );
    }

    // 5. Unsolicited ext 28 echo (client did NOT offer RecordSizeLimit) in TLS 1.3 SH/EE & TLS 1.2 SH!
    {
        let valid_body = 512u16.to_be_bytes();
        // TLS 1.3 EE
        let (mut c13_ee, kl13) = make_tls13_client(false);
        let res_ee = drive_synthetic_tls13_flight_to_finished(
            &mut c13_ee,
            &kl13,
            &[(28, &valid_body[..])],
            SyntheticCertFlight::Plain,
        );
        assert_eq!(
            res_ee,
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedEncryptedExtension
            ))
        );

        // TLS 1.3 SH
        let (mut c13_sh, _) = make_tls13_client(false);
        let mut ch_wire = Vec::new();
        c13_sh.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);
        let raw_sh = build_raw_server_hello_with_extra_ext(
            &ch.session_id,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            true,
            Some((NamedGroup::X25519, &[0x77; 32])),
            28,
            &valid_body,
        );
        c13_sh
            .read_tls(&mut raw_sh.as_slice())
            .unwrap();
        assert_eq!(
            c13_sh.process_new_packets(),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedServerHelloExtension
            ))
        );
        let mut alert_wire = Vec::new();
        c13_sh
            .write_tls(&mut alert_wire)
            .unwrap();
        assert_eq!(
            extract_plaintext_fatal_alert(&alert_wire),
            Some(crate::AlertDescription::UnsupportedExtension)
        );

        // TLS 1.2 SH
        let mut c12 = make_tls12_client(false);
        let res12 = drive_synthetic_tls12_handshake(&mut c12, &[(28, &valid_body[..])]);
        assert_eq!(
            res12.err(),
            Some(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedServerHelloExtension
            ))
        );
    }

    // 6. Deferred RFC 9345 Delegated Credentials (ext 34) echoed in TLS 1.2 SH / TLS 1.3 EE fails closed.
    {
        let mut c12 = make_tls12_client(true);
        assert_eq!(
            drive_synthetic_tls12_handshake(&mut c12, &[(34, &[0x00, 0x02, 0x04, 0x03])]).err(),
            Some(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedServerHelloExtension
            ))
        );

        let (mut c13, kl13) = make_tls13_client(true);
        assert_eq!(
            drive_synthetic_tls13_flight_to_finished(
                &mut c13,
                &kl13,
                &[(34, &[0x00, 0x02, 0x04, 0x03])],
                SyntheticCertFlight::Plain,
            ),
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedEncryptedExtension
            ))
        );
    }
}

#[test]
fn rsl_inbound_record_overflow_tls13_and_tls12() {
    // 1. TLS 1.3: Client offers RecordSizeLimit(64), server echoes RecordSizeLimit(512).
    //    Asymmetric limits: server -> client max TLSInnerPlaintext = 64 (content <= 63 without padding).
    let setup_tls13_64 = || {
        let key_log = Arc::new(CaptureKeyLog::default());
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(64));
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

        // Drive synthetic TLS 1.3 flight chunking server HS records to <= 63 B content (<= 64 B inner)!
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
                    random: Random([0x61; 32]),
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
        let mut send_hs_chunked = |client: &mut ClientConnection, hs: &[u8]| {
            for chunk in hs.chunks(63) {
                let rec =
                    tls13_encrypt_record_with_padding(&srv_hs_secret, srv_seq, 0x16, chunk, 0);
                srv_seq += 1;
                client
                    .read_tls(&mut rec.as_slice())
                    .unwrap();
                client.process_new_packets().unwrap();
            }
        };

        let mut transcript = Vec::new();
        transcript.extend_from_slice(&ch_hs);
        transcript.extend_from_slice(&sh_hs);

        let ee_hs = encode_raw_ee_hs(&[(28, &512u16.to_be_bytes())]);
        transcript.extend_from_slice(&ee_hs);
        send_hs_chunked(&mut client, &ee_hs);

        let (certs, key_der) = ecdsa_p256_server_cert_and_key();
        let cert_payload =
            crate::msgs::handshake::CertificatePayloadTls13::new(certs.iter(), None).get_encoding();
        let cert_hs = wrap_hs_msg(0x0b, &cert_payload);
        transcript.extend_from_slice(&cert_hs);
        send_hs_chunked(&mut client, &cert_hs);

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
        send_hs_chunked(&mut client, &cv_hs);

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
        send_hs_chunked(&mut client, &fin_hs);

        // Drain client Finished flight so app-data alerts are cleanly isolated.
        let mut drain = Vec::new();
        client.write_tls(&mut drain).unwrap();
        let srv_app_secret = key_log
            .server_app_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let cli_app_secret = key_log
            .client_app_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        (client, srv_app_secret, cli_app_secret)
    };

    // 1a. Exact 63B content (+ 1B type = 64B inner) -> ACCEPTED; 64B content (+ 1B type = 65B inner) -> record_overflow!
    {
        let (mut client, srv_app, cli_app) = setup_tls13_64();
        let ok_rec = tls13_encrypt_record_with_padding(&srv_app, 0, 0x17, &[0x41u8; 63], 0);
        client
            .read_tls(&mut ok_rec.as_slice())
            .unwrap();
        client
            .process_new_packets()
            .expect("TLS 1.3 63B content + 1B type = 64B inner must be accepted");
        let mut got = [0u8; 63];
        Read::read_exact(&mut client.reader(), &mut got).unwrap();
        assert_eq!(got, [0x41u8; 63]);

        let bad_rec = tls13_encrypt_record_with_padding(&srv_app, 1, 0x17, &[0x42u8; 64], 0);
        client
            .read_tls(&mut bad_rec.as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerSentOversizedRecord)
        );
        let mut alert_wire = Vec::new();
        client
            .write_tls(&mut alert_wire)
            .unwrap();
        assert_eq!(
            extract_tls13_fatal_alert(&alert_wire, &cli_app, 0),
            Some(crate::AlertDescription::RecordOverflow)
        );
    }

    // 1b. Padded TLS 1.3 record: 50B content + 1B type + 14B zero padding = 65B inner (> 64) -> record_overflow!
    {
        let (mut client, srv_app, cli_app) = setup_tls13_64();
        let padded_bad = tls13_encrypt_record_with_padding(&srv_app, 0, 0x17, &[0x43u8; 50], 14);
        client
            .read_tls(&mut padded_bad.as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerSentOversizedRecord)
        );
        let mut alert_wire = Vec::new();
        client
            .write_tls(&mut alert_wire)
            .unwrap();
        assert_eq!(
            extract_tls13_fatal_alert(&alert_wire, &cli_app, 0),
            Some(crate::AlertDescription::RecordOverflow)
        );
    }

    // 1c. Oversized EncryptedExtensions record itself (padded to 65B inner > 64 while echoing ext 28) -> record_overflow!
    {
        let key_log = Arc::new(CaptureKeyLog::default());
        let mut p = minimal_tls13_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(64));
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
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = parse_raw_client_hello(&ch_wire);

        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    random: Random([0x62; 32]),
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
        client
            .read_tls(&mut sh.into_wire_bytes().as_slice())
            .unwrap();
        client.process_new_packets().unwrap();

        let srv_hs = key_log
            .server_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let cli_hs = key_log
            .client_hs_secret
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let ee_hs = encode_raw_ee_hs(&[(28, &512u16.to_be_bytes())]);
        let pad_needed = 65usize.saturating_sub(ee_hs.len() + 1);
        let oversized_ee = tls13_encrypt_record_with_padding(&srv_hs, 0, 0x16, &ee_hs, pad_needed);
        client
            .read_tls(&mut oversized_ee.as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerSentOversizedRecord)
        );
        let mut alert_wire = Vec::new();
        client
            .write_tls(&mut alert_wire)
            .unwrap();
        assert_eq!(
            extract_tls13_fatal_alert(&alert_wire, &cli_hs, 0),
            Some(crate::AlertDescription::RecordOverflow)
        );
    }

    // 2. TLS 1.2: Client offers RecordSizeLimit(64), server echoes RecordSizeLimit(512).
    //    Server -> client 64B plaintext accepted; 65B plaintext -> record_overflow!
    {
        let mut p = minimal_tls12_dfm_profile();
        p.extensions
            .push(DfmExtensionTemplate::RecordSizeLimit(64));
        let cfg = make_dfm_client_config(default_provider(), &[&version::TLS12], p, Vec::new());
        let mut client =
            ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let (mut srv_dec, mut srv_enc, _) =
            drive_synthetic_tls12_handshake(&mut client, &[(28, &512u16.to_be_bytes())]).unwrap();

        // seq 1: 64B ApplicationData -> ACCEPTED
        let ok_rec = srv_enc
            .encrypt(
                PlainMessage {
                    typ: crate::ContentType::ApplicationData,
                    version: ProtocolVersion::TLSv1_2,
                    payload: Payload::new(vec![0x71u8; 64]),
                }
                .borrow_outbound(),
                1,
            )
            .unwrap();
        client
            .read_tls(&mut ok_rec.encode().as_slice())
            .unwrap();
        client
            .process_new_packets()
            .expect("TLS 1.2 64B plaintext must be accepted under L_cli=64");
        let mut got = [0u8; 64];
        Read::read_exact(&mut client.reader(), &mut got).unwrap();
        assert_eq!(got, [0x71u8; 64]);

        // seq 2: 65B ApplicationData -> REJECTED with PeerSentOversizedRecord + RecordOverflow!
        let bad_rec = srv_enc
            .encrypt(
                PlainMessage {
                    typ: crate::ContentType::ApplicationData,
                    version: ProtocolVersion::TLSv1_2,
                    payload: Payload::new(vec![0x72u8; 65]),
                }
                .borrow_outbound(),
                2,
            )
            .unwrap();
        client
            .read_tls(&mut bad_rec.encode().as_slice())
            .unwrap();
        assert_eq!(
            client.process_new_packets(),
            Err(Error::PeerSentOversizedRecord)
        );
        let mut alert_wire = Vec::new();
        client
            .write_tls(&mut alert_wire)
            .unwrap();
        let alert_recs = parse_raw_tls_records(&alert_wire);
        assert_eq!(alert_recs.len(), 1);
        assert_eq!(alert_recs[0].0, 0x15);
        let mut ct = alert_recs[0].2.clone();
        let plain_alert = srv_dec
            .decrypt(
                crate::crypto::cipher::InboundOpaqueMessage::new(
                    crate::ContentType::Alert,
                    ProtocolVersion::TLSv1_2,
                    &mut ct,
                ),
                1, // seq 0 was client Finished
            )
            .unwrap();
        assert_eq!(
            plain_alert.payload,
            &[2u8, u8::from(crate::AlertDescription::RecordOverflow)]
        );
    }
}

fn make_rsl_tls13_test_client(
    dfm: bool,
    offer_rsl: bool,
) -> (ClientConnection, Arc<CaptureKeyLog>) {
    let key_log = Arc::new(CaptureKeyLog::default());
    let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(ecdsa_p256_roots())
        .with_no_client_auth();
    cfg.key_log = key_log.clone();
    if dfm {
        let mut p = minimal_tls13_dfm_profile();
        if offer_rsl {
            p.extensions
                .push(DfmExtensionTemplate::RecordSizeLimit(4096));
        }
        cfg.dfm_profile = Some(Arc::new(p));
    }
    (
        ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap(),
        key_log,
    )
}

fn drive_rsl_sh_and_ee(
    client: &mut ClientConnection,
    key_log: &CaptureKeyLog,
    ee_exts: &[(u16, &[u8])],
) -> (Vec<u8>, u64) {
    let mut ch_wire = Vec::new();
    client.write_tls(&mut ch_wire).unwrap();
    let ch = parse_raw_client_hello(&ch_wire);
    let sh = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0x63; 32]),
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
            },
        ))),
    };
    let sh_wire = sh.into_wire_bytes();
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
    let ee_hs = encode_raw_ee_hs(ee_exts);
    let rec = tls13_encrypt_record_with_padding(&srv_hs_secret, 0, 0x16, &ee_hs, 0);
    client
        .read_tls(&mut rec.as_slice())
        .unwrap();
    client.process_new_packets().unwrap();
    (srv_hs_secret, 1)
}

#[test]
fn rsl_misplaced_ext28_in_certificate_request() {
    let encode_cr_with_extra_ext = |extra_ext: Option<(u16, &[u8])>| -> Vec<u8> {
        let mut cr_body = vec![0u8]; // empty context
        let mut cr_exts = Vec::new();
        u16::from(ExtensionType::SignatureAlgorithms).encode(&mut cr_exts);
        4u16.encode(&mut cr_exts);
        2u16.encode(&mut cr_exts);
        SignatureScheme::ECDSA_NISTP256_SHA256.encode(&mut cr_exts);
        if let Some((typ, val)) = extra_ext {
            typ.encode(&mut cr_exts);
            (val.len() as u16).encode(&mut cr_exts);
            cr_exts.extend_from_slice(val);
        }
        (cr_exts.len() as u16).encode(&mut cr_body);
        cr_body.extend_from_slice(&cr_exts);
        wrap_hs_msg(0x0d, &cr_body)
    };

    let rsl_512 = 512u16.to_be_bytes();
    let (mut client, kl) = make_rsl_tls13_test_client(true, true);
    let (srv_hs, seq) = drive_rsl_sh_and_ee(&mut client, &kl, &[(28, &rsl_512[..])]);
    let cr_hs = encode_cr_with_extra_ext(Some((28, &rsl_512[..])));
    let rec = tls13_encrypt_record_with_padding(&srv_hs, seq, 0x16, &cr_hs, 0);
    client
        .read_tls(&mut rec.as_slice())
        .unwrap();
    let res = client.process_new_packets();
    assert_eq!(
        res,
        Err(Error::Dfm(DfmError::MisplacedRecordSizeLimit(
            crate::HandshakeType::CertificateRequest
        )))
    );
    let mut alert_wire = Vec::new();
    client
        .write_tls(&mut alert_wire)
        .unwrap();
    let cli_hs = kl
        .client_hs_secret
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert_eq!(
        extract_tls13_fatal_alert(&alert_wire, &cli_hs, 0),
        Some(crate::AlertDescription::IllegalParameter)
    );

    // Truly unknown extension 0x9999 in DFM CR must still be ignored.
    let (mut c_unk, kl_unk) = make_rsl_tls13_test_client(true, true);
    let (srv_hs_unk, seq_unk) = drive_rsl_sh_and_ee(&mut c_unk, &kl_unk, &[(28, &rsl_512[..])]);
    let cr_unk = encode_cr_with_extra_ext(Some((0x9999, &[0x01, 0x02])));
    let rec_unk = tls13_encrypt_record_with_padding(&srv_hs_unk, seq_unk, 0x16, &cr_unk, 0);
    c_unk
        .read_tls(&mut rec_unk.as_slice())
        .unwrap();
    c_unk
        .process_new_packets()
        .expect("unknown extension 0x9999 in DFM CR must stay ignored");

    // Non-DFM client receiving CR with ext 28 preserves upstream ignore behavior.
    let (mut c_non, kl_non) = make_rsl_tls13_test_client(false, false);
    let (srv_hs_non, seq_non) = drive_rsl_sh_and_ee(&mut c_non, &kl_non, &[]);
    let rec_non = tls13_encrypt_record_with_padding(&srv_hs_non, seq_non, 0x16, &cr_hs, 0);
    c_non
        .read_tls(&mut rec_non.as_slice())
        .unwrap();
    c_non
        .process_new_packets()
        .expect("non-DFM CR with ext 28 must preserve upstream behavior");
}

#[test]
fn rsl_misplaced_ext28_in_new_session_ticket() {
    let encode_nst_with_extra_ext = |extra_ext: Option<(u16, &[u8])>| -> Vec<u8> {
        let mut body = Vec::new();
        3600u32.encode(&mut body); // lifetime
        0x11223344u32.encode(&mut body); // age_add
        1u8.encode(&mut body); // nonce len
        body.push(0x01); // nonce
        4u16.encode(&mut body); // ticket len (non-empty)
        body.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let mut exts = Vec::new();
        if let Some((typ, val)) = extra_ext {
            typ.encode(&mut exts);
            (val.len() as u16).encode(&mut exts);
            exts.extend_from_slice(val);
        }
        (exts.len() as u16).encode(&mut body);
        body.extend_from_slice(&exts);
        wrap_hs_msg(0x04, &body)
    };

    let rsl_512 = 512u16.to_be_bytes();
    let (mut client, kl) = make_rsl_tls13_test_client(true, true);
    drive_synthetic_tls13_flight_to_finished(
        &mut client,
        &kl,
        &[(28, &rsl_512[..])],
        SyntheticCertFlight::Plain,
    )
    .unwrap();
    let mut cli_fin = Vec::new();
    client.write_tls(&mut cli_fin).unwrap();

    let srv_app = kl
        .server_app_secret
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    let cli_app = kl
        .client_app_secret
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    let nst_hs = encode_nst_with_extra_ext(Some((28, &rsl_512[..])));
    let rec = tls13_encrypt_record_with_padding(&srv_app, 0, 0x16, &nst_hs, 0);
    client
        .read_tls(&mut rec.as_slice())
        .unwrap();
    let res = client.process_new_packets();
    assert_eq!(
        res,
        Err(Error::Dfm(DfmError::MisplacedRecordSizeLimit(
            crate::HandshakeType::NewSessionTicket
        )))
    );
    let mut alert_wire = Vec::new();
    client
        .write_tls(&mut alert_wire)
        .unwrap();
    assert_eq!(
        extract_tls13_fatal_alert(&alert_wire, &cli_app, 0),
        Some(crate::AlertDescription::IllegalParameter)
    );

    // Truly unknown extension 0x9999 in DFM NST must still be ignored.
    let (mut c_unk, kl_unk) = make_rsl_tls13_test_client(true, true);
    drive_synthetic_tls13_flight_to_finished(
        &mut c_unk,
        &kl_unk,
        &[(28, &rsl_512[..])],
        SyntheticCertFlight::Plain,
    )
    .unwrap();
    let mut fin_unk = Vec::new();
    c_unk.write_tls(&mut fin_unk).unwrap();
    let srv_app_unk = kl_unk
        .server_app_secret
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    let nst_unk = encode_nst_with_extra_ext(Some((0x9999, &[0x01, 0x02])));
    let rec_unk = tls13_encrypt_record_with_padding(&srv_app_unk, 0, 0x16, &nst_unk, 0);
    c_unk
        .read_tls(&mut rec_unk.as_slice())
        .unwrap();
    c_unk
        .process_new_packets()
        .expect("unknown extension 0x9999 in DFM NST must stay ignored");

    // Non-DFM client receiving NST with ext 28 preserves upstream ignore behavior.
    let (mut c_non, kl_non) = make_rsl_tls13_test_client(false, false);
    drive_synthetic_tls13_flight_to_finished(&mut c_non, &kl_non, &[], SyntheticCertFlight::Plain)
        .unwrap();
    let mut fin_non = Vec::new();
    c_non.write_tls(&mut fin_non).unwrap();
    let srv_app_non = kl_non
        .server_app_secret
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    let rec_non = tls13_encrypt_record_with_padding(&srv_app_non, 0, 0x16, &nst_hs, 0);
    c_non
        .read_tls(&mut rec_non.as_slice())
        .unwrap();
    c_non
        .process_new_packets()
        .expect("non-DFM NST with ext 28 must preserve upstream behavior");
}

#[test]
fn rsl_misplaced_ext28_in_hello_retry_request() {
    let encode_raw_hrr_with_extra_ext = |session_id: &[u8], extra_ext: (u16, &[u8])| -> Vec<u8> {
        let mut exts = Vec::new();
        // supported_versions = TLS 1.3
        u16::from(ExtensionType::SupportedVersions).encode(&mut exts);
        2u16.encode(&mut exts);
        ProtocolVersion::TLSv1_3.encode(&mut exts);
        // cookie = [0x01, 0x02]
        u16::from(ExtensionType::Cookie).encode(&mut exts);
        4u16.encode(&mut exts);
        2u16.encode(&mut exts);
        exts.extend_from_slice(&[0x01, 0x02]);
        // extra extension
        extra_ext.0.encode(&mut exts);
        (extra_ext.1.len() as u16).encode(&mut exts);
        exts.extend_from_slice(extra_ext.1);

        let mut body = Vec::new();
        ProtocolVersion::TLSv1_2.encode(&mut body);
        body.extend_from_slice(&[
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ]);
        (session_id.len() as u8).encode(&mut body);
        body.extend_from_slice(session_id);
        CipherSuite::TLS13_AES_128_GCM_SHA256.encode(&mut body);
        0u8.encode(&mut body);
        (exts.len() as u16).encode(&mut body);
        body.extend_from_slice(&exts);

        let hs = wrap_hs_msg(0x02, &body);
        let mut rec = vec![0x16u8];
        ProtocolVersion::TLSv1_2.encode(&mut rec);
        (hs.len() as u16).encode(&mut rec);
        rec.extend_from_slice(&hs);
        rec
    };

    let rsl_512 = 512u16.to_be_bytes();

    // Offered RSL in DFM HRR -> fatal illegal_parameter
    let (mut c_off, _) = make_rsl_tls13_test_client(true, true);
    let mut ch_wire = Vec::new();
    c_off.write_tls(&mut ch_wire).unwrap();
    let ch = parse_raw_client_hello(&ch_wire);
    let hrr_rsl = encode_raw_hrr_with_extra_ext(&ch.session_id, (28, &rsl_512[..]));
    c_off
        .read_tls(&mut hrr_rsl.as_slice())
        .unwrap();
    assert_eq!(
        c_off.process_new_packets(),
        Err(Error::Dfm(DfmError::MisplacedRecordSizeLimit(
            crate::HandshakeType::HelloRetryRequest
        )))
    );
    let mut alert_wire = Vec::new();
    c_off
        .write_tls(&mut alert_wire)
        .unwrap();
    assert_eq!(
        extract_plaintext_fatal_alert(&alert_wire),
        Some(crate::AlertDescription::IllegalParameter)
    );

    // Unoffered RSL in DFM HRR -> UnknownHelloRetryRequestExtension + unsupported_extension
    let (mut c_unoff, _) = make_rsl_tls13_test_client(true, false);
    let mut ch_unoff = Vec::new();
    c_unoff
        .write_tls(&mut ch_unoff)
        .unwrap();
    let ch_u = parse_raw_client_hello(&ch_unoff);
    let hrr_u = encode_raw_hrr_with_extra_ext(&ch_u.session_id, (28, &rsl_512[..]));
    c_unoff
        .read_tls(&mut hrr_u.as_slice())
        .unwrap();
    assert_eq!(
        c_unoff.process_new_packets(),
        Err(Error::InvalidMessage(
            crate::InvalidMessage::UnknownHelloRetryRequestExtension
        ))
    );
    let mut alert_u = Vec::new();
    c_unoff.write_tls(&mut alert_u).unwrap();
    assert_eq!(
        extract_plaintext_fatal_alert(&alert_u),
        Some(crate::AlertDescription::UnsupportedExtension)
    );

    // Truly unknown ext 0x9999 in DFM HRR -> UnknownHelloRetryRequestExtension + unsupported_extension
    let (mut c_unk, _) = make_rsl_tls13_test_client(true, true);
    let mut ch_unk = Vec::new();
    c_unk.write_tls(&mut ch_unk).unwrap();
    let ch_k = parse_raw_client_hello(&ch_unk);
    let hrr_k = encode_raw_hrr_with_extra_ext(&ch_k.session_id, (0x9999, &[0x01, 0x02]));
    c_unk
        .read_tls(&mut hrr_k.as_slice())
        .unwrap();
    assert_eq!(
        c_unk.process_new_packets(),
        Err(Error::InvalidMessage(
            crate::InvalidMessage::UnknownHelloRetryRequestExtension
        ))
    );
    let mut alert_k = Vec::new();
    c_unk.write_tls(&mut alert_k).unwrap();
    assert_eq!(
        extract_plaintext_fatal_alert(&alert_k),
        Some(crate::AlertDescription::UnsupportedExtension)
    );
}

#[test]
fn rsl_misplaced_ext28_in_certificate() {
    let encode_cert_with_entry_ext = |ext_id: u16, ext_val: &[u8]| -> Vec<u8> {
        let (certs, _) = ecdsa_p256_server_cert_and_key();
        let cert_der = certs[0].as_ref();
        let mut ext_bytes = Vec::new();
        ext_id.encode(&mut ext_bytes);
        (ext_val.len() as u16).encode(&mut ext_bytes);
        ext_bytes.extend_from_slice(ext_val);

        let mut entry = Vec::new();
        crate::msgs::codec::u24(cert_der.len() as u32).encode(&mut entry);
        entry.extend_from_slice(cert_der);
        (ext_bytes.len() as u16).encode(&mut entry);
        entry.extend_from_slice(&ext_bytes);

        let mut body = vec![0u8]; // empty context
        crate::msgs::codec::u24(entry.len() as u32).encode(&mut body);
        body.extend_from_slice(&entry);
        wrap_hs_msg(0x0b, &body)
    };

    let rsl_512 = 512u16.to_be_bytes();
    let (mut c_dfm, kl) = make_rsl_tls13_test_client(true, true);
    let (srv_hs, seq) = drive_rsl_sh_and_ee(&mut c_dfm, &kl, &[(28, &rsl_512[..])]);
    let cert_rsl = encode_cert_with_entry_ext(28, &rsl_512[..]);
    let rec = tls13_encrypt_record_with_padding(&srv_hs, seq, 0x16, &cert_rsl, 0);
    c_dfm
        .read_tls(&mut rec.as_slice())
        .unwrap();
    assert_eq!(
        c_dfm.process_new_packets(),
        Err(Error::Dfm(DfmError::MisplacedRecordSizeLimit(
            crate::HandshakeType::Certificate
        )))
    );
    let mut alert_wire = Vec::new();
    c_dfm
        .write_tls(&mut alert_wire)
        .unwrap();
    let cli_hs = kl
        .client_hs_secret
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert_eq!(
        extract_tls13_fatal_alert(&alert_wire, &cli_hs, 0),
        Some(crate::AlertDescription::IllegalParameter)
    );

    // Truly unknown ext 0x9999 in DFM Certificate -> UnknownCertificateExtension + decode_error
    let (mut c_unk, kl_unk) = make_rsl_tls13_test_client(true, true);
    let (srv_hs_u, seq_u) = drive_rsl_sh_and_ee(&mut c_unk, &kl_unk, &[(28, &rsl_512[..])]);
    let cert_unk = encode_cert_with_entry_ext(0x9999, &[0x01, 0x02]);
    let rec_u = tls13_encrypt_record_with_padding(&srv_hs_u, seq_u, 0x16, &cert_unk, 0);
    c_unk
        .read_tls(&mut rec_u.as_slice())
        .unwrap();
    assert_eq!(
        c_unk.process_new_packets(),
        Err(Error::InvalidMessage(
            crate::InvalidMessage::UnknownCertificateExtension
        ))
    );
    let mut alert_u = Vec::new();
    c_unk.write_tls(&mut alert_u).unwrap();
    let cli_hs_u = kl_unk
        .client_hs_secret
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert_eq!(
        extract_tls13_fatal_alert(&alert_u, &cli_hs_u, 0),
        Some(crate::AlertDescription::DecodeError)
    );

    // Non-DFM Certificate with ext 28 -> preserves UnknownCertificateExtension + decode_error
    let (mut c_non, kl_non) = make_rsl_tls13_test_client(false, false);
    let (srv_hs_n, seq_n) = drive_rsl_sh_and_ee(&mut c_non, &kl_non, &[]);
    let rec_n = tls13_encrypt_record_with_padding(&srv_hs_n, seq_n, 0x16, &cert_rsl, 0);
    c_non
        .read_tls(&mut rec_n.as_slice())
        .unwrap();
    assert_eq!(
        c_non.process_new_packets(),
        Err(Error::InvalidMessage(
            crate::InvalidMessage::UnknownCertificateExtension
        ))
    );
    let mut alert_n = Vec::new();
    c_non.write_tls(&mut alert_n).unwrap();
    let cli_hs_n = kl_non
        .client_hs_secret
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert_eq!(
        extract_tls13_fatal_alert(&alert_n, &cli_hs_n, 0),
        Some(crate::AlertDescription::DecodeError)
    );
}

#[test]
fn dfm_kernel_connection_nst_stays_stateless_and_rejects_misplaced_rsl() {
    use crate::client::UnbufferedClientConnection;
    use crate::unbuffered::{ConnectionState, UnbufferedStatus};

    let mut p = minimal_tls13_dfm_profile();
    p.extensions
        .push(DfmExtensionTemplate::RecordSizeLimit(4096));
    let mut cfg = ClientConfig::builder_with_provider(default_provider().into())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(ecdsa_p256_roots())
        .with_no_client_auth();
    cfg.enable_secret_extraction = true;
    let store = Arc::new(crate::client::ClientSessionMemoryCache::new(16));
    cfg.resumption = crate::client::Resumption::store(store.clone());
    cfg.dfm_profile = Some(Arc::new(p));

    let mut client = UnbufferedClientConnection::new(
        Arc::new(cfg),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut server =
        ServerConnection::new(make_server_config(default_provider(), &[&version::TLS13])).unwrap();

    let mut incoming = Vec::new();
    let mut out_buf = vec![0u8; 32 * 1024];
    loop {
        let UnbufferedStatus { discard, state } = client.process_tls_records(&mut incoming);
        let done = match state.unwrap() {
            ConnectionState::EncodeTlsData(mut enc) => {
                let n = enc.encode(&mut out_buf).unwrap();
                server
                    .read_tls(&mut &out_buf[..n])
                    .unwrap();
                server.process_new_packets().unwrap();
                server.write_tls(&mut incoming).unwrap();
                false
            }
            ConnectionState::TransmitTlsData(xmit) => {
                xmit.done();
                false
            }
            ConnectionState::BlockedHandshake => {
                server.write_tls(&mut incoming).unwrap();
                false
            }
            ConnectionState::WriteTraffic(_) | ConnectionState::ReadTraffic(_) => true,
            other => panic!("unexpected unbuffered state: {other:?}"),
        };
        incoming.drain(..discard);
        if done {
            break;
        }
    }

    let (_secrets, mut kconn) = client
        .dangerous_into_kernel_connection()
        .unwrap();

    // 1. Valid NST payload is ignored without caching any ticket (DFM statelessness).
    let mut valid_nst = Vec::new();
    3600u32.encode(&mut valid_nst); // lifetime
    1u32.encode(&mut valid_nst); // age_add
    1u8.encode(&mut valid_nst); // nonce len
    valid_nst.push(0xaa);
    4u16.encode(&mut valid_nst); // ticket len
    valid_nst.extend_from_slice(&[1, 2, 3, 4]);
    0u16.encode(&mut valid_nst); // empty extensions
    kconn
        .handle_new_session_ticket(&valid_nst)
        .expect("DFM KernelConnection must accept valid NST without error");
    assert!(
        crate::client::ClientSessionStore::take_tls13_ticket(
            store.as_ref(),
            &ServerName::try_from("localhost").unwrap(),
        )
        .is_none(),
        "DFM KernelConnection must remain stateless and not store TLS 1.3 tickets"
    );

    // 2. NST carrying misplaced RFC 8449 ext 28 is rejected with MisplacedRecordSizeLimit.
    let mut bad_nst = valid_nst[..valid_nst.len() - 2].to_vec();
    6u16.encode(&mut bad_nst); // extensions len = 2B type + 2B len + 2B value
    28u16.encode(&mut bad_nst);
    2u16.encode(&mut bad_nst);
    512u16.encode(&mut bad_nst);
    assert_eq!(
        kconn.handle_new_session_ticket(&bad_nst),
        Err(Error::Dfm(DfmError::MisplacedRecordSizeLimit(
            crate::HandshakeType::NewSessionTicket
        )))
    );
}

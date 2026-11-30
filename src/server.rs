use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    future::poll_fn,
    net::SocketAddr,
    path::PathBuf,
    sync::{LazyLock, OnceLock},
    task::Poll,
    time::{Duration, SystemTime},
};

use anyhow::{Context, anyhow, bail};
use axum::{Router, body::Bytes, routing::get};
use clap::Parser;
use dioxus::prelude::*;
use futures_util::{FutureExt, TryFutureExt};
use jiff::{Span, SpanRelativeTo, ToSpan, ZonedDateTime};
use lettre::{AsyncTransport, Message};
use rand::RngExt;
use reqwest::{
    Client, Method, StatusCode, Url,
    header::{HeaderName, HeaderValue},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{io::AsyncWriteExt, net::TcpListener, sync::Mutex};
use tokio_util::time::DelayQueue;
use x509_parser::{
    certification_request::X509CertificationRequest,
    pem::Pem,
    prelude::{FromDer, X509Certificate},
    revocation_list::CertificateRevocationList,
    x509::X509Name,
};

use crate::{OnlineStatus, ProxyStatus, SiteInfo};

#[derive(Debug, Parser)]
pub struct Config {
    /// The vault token used to access the PKI secrets.
    #[clap(long, env, default_value = "/run/secrets/pki.secret")]
    vault_token_file: PathBuf,

    /// The URL of the vault server.
    #[clap(long, env)]
    vault_url: Url,

    /// The URL of the beam broker.
    #[clap(long, env)]
    broker_url: Url,

    /// Beam broker id, used to verify the csr common name.
    #[clap(long, env)]
    broker_id: String,

    /// The public base URL of this service, used for generating the link in the email.
    #[clap(long, env)]
    public_base_url: Url,

    /// The api key used to access the monitoring endpoint of the broker.
    #[clap(long, env)]
    broker_monitoring_key: String,

    /// Bind addr of the public interface of this service
    #[clap(long, env, default_value = "0.0.0.0:3000")]
    public_addr: SocketAddr,

    /// Bind addr of the admin interface of this service
    /// This should not be exposed to the public and is used for administrative tasks.
    #[clap(long, env, default_value_t = dioxus::cli_config::fullstack_address_or_localhost())]
    admin_addr: SocketAddr,

    /// PKI realm of vault in which the beam certificates are stored.
    #[clap(long, env, default_value = "samply_pki")]
    pki_realm: String,

    /// Default role used to sign the beam certificates.
    #[clap(long, env, default_value = "samply-beam-default-role")]
    pki_default_role: String,

    /// The duration for which the beam certificates will be resigned for.
    #[clap(long, env, default_value = "7d", value_parser=parse_eth_ttl)]
    pki_eth_ttl: Duration,

    /// Full URL to the SMTP server including auth, e.g. `smtp://user:password@localhost:587`
    /// Used for sending emails to users when they register a new bridgehead.
    #[clap(long, env)]
    smtp_url: Option<Url>,

    /// Directory where the CSRs for broker registration are used are stored.
    #[clap(long, env, default_value = "/csr")]
    csr_dir: PathBuf,

    /// Directory where the local database of this service is stored.
    #[clap(long, env)]
    db_dir: PathBuf,

    /// Broker log directory
    #[clap(long, env)]
    pub(crate) broker_log_dir: Option<PathBuf>,

    /// The email template used for the invitation email.
    /// The template should contain the placeholders `SITE_ID`, `URL` and `TOKEN` which will be replaced accordingly.
    #[clap(long, env, default_value = DEFAULT_EMAIL_TEMPLATE)]
    email_template: String,
}

const DEFAULT_EMAIL_TEMPLATE: &str = "\
    You have been invited to register a bridgehead named SITE_ID with the beam network.\n\
    After enrolling your bridgehead you can submit your CSR here:\n\
    URL with the following token 'TOKEN'";

fn parse_eth_ttl(string: &str) -> anyhow::Result<Duration> {
    let span: Span = string.parse()?;
    let new_cert_ttl: Duration = span
        .to_duration(SpanRelativeTo::days_are_24_hours())?
        .try_into()?;
    anyhow::ensure!(
        new_cert_ttl > CERT_RENEW_THRESHOLD,
        "pki_eth_ttl needs to be greater than {}h",
        CERT_RENEW_THRESHOLD.as_secs() / 60 / 60
    );
    Ok(new_cert_ttl)
}

pub(crate) static CONFIG: LazyLock<Config> = LazyLock::new(Config::parse);
static VAULT_CLIENT: LazyLock<Client> = LazyLock::new(|| {
    Client::builder()
        .default_headers(
            [(
                HeaderName::from_static("x-vault-token"),
                HeaderValue::from_str(
                    std::fs::read_to_string(&CONFIG.vault_token_file)
                        .expect("Failed to read vault token")
                        .trim(),
                )
                .unwrap(),
            )]
            .into_iter()
            .collect(),
        )
        .build()
        .unwrap()
});
static CERT_WAIT_QUEUE: LazyLock<Mutex<DelayQueue<String>>> = LazyLock::new(|| Default::default());
static CERTS: LazyLock<CertDb> =
    LazyLock::new(|| CertDb(sled::open(&CONFIG.db_dir).expect("Failed to open db")));

const CERT_RENEW_THRESHOLD: Duration = Duration::from_secs(60 * 60 * 24);

pub async fn launch() -> anyhow::Result<()> {
    dioxus::logger::initialize_default();
    let mut attempt: u8 = 1;
    while let Err(e) = update_expiration_queue().await {
        if attempt > 20 {
            bail!("Failed to reach vault: {e:#?}");
        }
        attempt += 1;
        tracing::info!("Failed to reach vault, retrying in 10s: {e:#}");
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    tokio::spawn(async move {
        let mut faulty_proxy_ids = HashSet::new();
        loop {
            let Some(expired) = async {
                let mut lock = CERT_WAIT_QUEUE.lock().await;
                poll_fn(|cx| match lock.poll_expired(cx) {
                    Poll::Ready(r) => Poll::Ready(r),
                    Poll::Pending => Poll::Ready(None),
                })
                .await
            }
            .await
            else {
                // No certs registered check back in 1m
                tokio::time::sleep(Duration::from_secs(60)).await;
                // Refresh the expiration queue if we are empty after having skipped the signing of the last cert in the queue for whatever reason (e.g. expired or faulty)
                if CERT_WAIT_QUEUE.lock().await.is_empty() {
                    if let Err(e) = update_expiration_queue().await {
                        tracing::error!("Failed to update expiration queue: {e:#}");
                    }
                }
                continue;
            };
            if faulty_proxy_ids.contains(expired.get_ref()) {
                tracing::info!("Skipping signing of faulty cert for {}", expired.get_ref());
                continue;
            }
            let resign_until = match CERTS.get_or_create(expired.get_ref()).await {
                Ok(DbCert::Enrolled { resign_until, .. }) => resign_until,
                Ok(DbCert::Pending { .. }) => {
                    tracing::error!("Pending cert ended up in the queue: {}", expired.get_ref());
                    continue;
                }
                Err(e) => {
                    tracing::warn!("Failed to get cert info for {}: {e:#}", expired.get_ref());
                    faulty_proxy_ids.insert(expired.into_inner());
                    continue;
                }
            };
            if resign_until < ZonedDateTime::now() {
                tracing::warn!(
                    "Cert for {:?} has expired and is not scheduled for resigning",
                    expired.get_ref()
                );
                continue;
            }
            if let Err(e) = tokio::fs::read(CONFIG.csr_dir.join(format!(
                "{}.csr",
                expired.get_ref().split_once('.').unwrap().0
            )))
            .err_into()
            .and_then(|csr| async move { sign_csr(&csr).await })
            .await
            {
                tracing::warn!("Failed to sign csr for {}: {e:#}", expired.get_ref());
                if e.downcast_ref::<reqwest::Error>().is_none() {
                    tracing::warn!("Skipping signing of faulty cert for {}", expired.get_ref());
                    faulty_proxy_ids.insert(expired.into_inner());
                }
            };
            if let Err(e) = update_expiration_queue().await {
                tracing::error!("Failed to update expiration queue: {e:#}");
            }
        }
    });
    let admin_listener = TcpListener::bind(CONFIG.admin_addr).await?;
    let public_listener = TcpListener::bind(CONFIG.public_addr).await?;
    tokio::try_join!(
        axum::serve(admin_listener, dioxus::server::router(crate::App)),
        axum::serve(
            public_listener,
            Router::new().route(
                "/",
                get(submit::submit_csr_page).post(submit::submit_handler)
            )
        )
    )?;
    Ok(())
}

#[tracing::instrument(level = "debug")]
async fn update_expiration_queue() -> anyhow::Result<()> {
    let (pems, crl) = tokio::try_join!(get_all_vault_pems(), get_crl())?;
    let newest_certs = get_newest_cert_per_cn(&pems, CertificateRevocationList::from_der(&crl)?.1)?;
    let mut certs_queue = CERT_WAIT_QUEUE.lock().await;
    certs_queue.clear();
    for (proxy_id, cert) in newest_certs {
        // Skip certs that are already enrolled and should not be renewed
        if CERTS.get_or_create(&proxy_id).await
            .map(|cert| matches!(cert, DbCert::Enrolled { resign_until, .. } if resign_until < ZonedDateTime::now()))
            .unwrap_or(false) {
            continue;
        }
        certs_queue.insert(
            proxy_id,
            get_ttl(&cert)
                .unwrap()
                .try_into()
                .unwrap_or(Duration::ZERO)
                .saturating_sub(CERT_RENEW_THRESHOLD),
        );
    }
    Ok(())
}

struct CertDb(sled::Db);

impl CertDb {
    #[tracing::instrument(skip(self))]
    async fn get_or_create(&self, proxy_id: &str) -> anyhow::Result<DbCert> {
        if let Some(cert_info) = self.0.get(proxy_id)? {
            return Ok(serde_json::from_slice(&cert_info)?);
        }
        let email = {
            let proxy_name = proxy_id
                .split_once('.')
                .ok_or(anyhow!("Invalid proxy id"))?
                .0;
            let csr_file = CONFIG.csr_dir.join(format!("{proxy_name}.csr"));
            let csr = tokio::fs::read(&csr_file)
                .await
                .with_context(|| format!("No matching csr: {csr_file:?}"))?;
            let pem = x509_parser::pem::parse_x509_pem(&csr)?.1;
            let csr = X509CertificationRequest::from_der(&pem.contents)?.1;
            let cn = csr.certification_request_info.subject.get_cn()?;
            if cn != proxy_id {
                bail!("Csr for {proxy_id} has an invalid common name: {cn}")
            }
            csr.certification_request_info
                .subject
                .get_email()?
                .map(Into::into)
        };
        let cert = DbCert::Enrolled {
            email,
            resign_until: &ZonedDateTime::now() + 1.year(),
            first_insert: ZonedDateTime::now(),
        };
        self.0
            .insert(proxy_id.as_bytes(), serde_json::to_vec(&cert)?)?;
        self.0.flush_async().await?;
        Ok(cert)
    }

    fn get(&self, proxy_id: &str) -> anyhow::Result<Option<DbCert>> {
        if let Some(cert_info) = self.0.get(proxy_id)? {
            Ok(Some(serde_json::from_slice(&cert_info)?))
        } else {
            Ok(None)
        }
    }

    async fn remove(&self, proxy_id: &str) -> anyhow::Result<Option<DbCert>> {
        let rem = self.0.remove(proxy_id.as_bytes())?;
        self.0.flush_async().await?;
        Ok(rem.map(|cert| serde_json::from_slice(&cert)).transpose()?)
    }

    fn insert(&self, proxy_id: &str, cert: &DbCert) -> anyhow::Result<()> {
        self.0
            .insert(proxy_id.as_bytes(), serde_json::to_vec(cert)?)?;
        self.0.flush()?;
        Ok(())
    }

    fn get_all_pending(&self) -> Vec<(String, DbCert)> {
        self.0
            .iter()
            .flatten()
            .flat_map(|(k, cert)| {
                anyhow::Ok((
                    String::from_utf8(k.to_vec())?,
                    serde_json::from_slice::<DbCert>(&cert)?,
                ))
            })
            .filter(|(_, c)| matches!(c, DbCert::Pending { .. }))
            .collect()
    }
}

#[derive(Debug, Serialize, Deserialize)]
enum DbCert {
    Pending {
        email: String,
        sent: ZonedDateTime,
        otp: String,
    },
    Enrolled {
        email: Option<String>,
        resign_until: ZonedDateTime,
        first_insert: ZonedDateTime,
    },
}

impl DbCert {
    fn get_email(&self) -> Option<&str> {
        match self {
            DbCert::Pending { email, .. } => Some(&email),
            DbCert::Enrolled { email, .. } => email.as_deref(),
        }
    }
}

async fn get_crl() -> anyhow::Result<Bytes> {
    VAULT_CLIENT
        .get(
            CONFIG
                .vault_url
                .join(&format!("/v1/{}/crl", CONFIG.pki_realm))?,
        )
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .err_into()
        .await
}

async fn get_all_vault_pems() -> anyhow::Result<Vec<Pem>> {
    let res: serde_json::Value = VAULT_CLIENT
        .request(
            Method::from_bytes(b"LIST").unwrap(),
            CONFIG
                .vault_url
                .join(&format!("/v1/{}/certs", CONFIG.pki_realm))
                .unwrap(),
        )
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let serials: Vec<String> = Deserialize::deserialize(&res["data"]["keys"])?;
    serials
        .into_iter()
        .map(|s| async move {
            let value = VAULT_CLIENT
                .get(
                    CONFIG
                        .vault_url
                        .join(&format!("/v1/{}/cert/{s}", CONFIG.pki_realm))
                        .unwrap(),
                )
                .send()
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?;
            let cert: String = Deserialize::deserialize(&value["data"]["certificate"])?;
            anyhow::Ok(x509_parser::pem::parse_x509_pem(cert.as_bytes())?.1)
        })
        .collect::<futures_util::future::TryJoinAll<_>>()
        .await
}

fn get_newest_cert_per_cn<'a>(
    pems: &'a [Pem],
    crl: CertificateRevocationList,
) -> anyhow::Result<HashMap<String, X509Certificate<'a>>> {
    let mut newest_certs = HashMap::<String, X509Certificate<'a>>::new();
    for pem in pems.iter() {
        let cert = pem.parse_x509()?;
        let cn = cert.subject.get_cn()?.to_owned();
        if !cn.ends_with(&CONFIG.broker_id) {
            tracing::warn!(
                "Skipping cert with CN {cn} as it does not end with the broker id {}",
                CONFIG.broker_id
            );
            continue;
        }
        if crl
            .iter_revoked_certificates()
            .any(|revoked| revoked.serial() == &cert.serial)
        {
            continue;
        }
        match newest_certs.entry(cn) {
            Entry::Occupied(mut entry)
                if entry.get().validity.not_after.timestamp()
                    < cert.validity.not_after.timestamp() =>
            {
                entry.insert(cert);
            }
            Entry::Occupied(..) => (),
            Entry::Vacant(empty) => {
                empty.insert(cert);
            }
        }
    }
    Ok(newest_certs)
}

pub async fn get_certs() -> anyhow::Result<Vec<SiteInfo>> {
    let (pems, crl) = tokio::try_join!(get_all_vault_pems(), get_crl())?;
    let newest_certs = get_newest_cert_per_cn(&pems, CertificateRevocationList::from_der(&crl)?.1)?;
    // Find newest cert for each proxy
    let mut status = newest_certs
        .into_iter()
        .map(|(proxy_id, cert)| {
            let err_context = format!("Failed to get cert info for {proxy_id}");
            async move {
                let db_cert = CERTS
                    .get_or_create(&proxy_id)
                    .await?;
                let resign_until = match &db_cert {
                    DbCert::Pending { email, sent, .. } => {
                        tracing::warn!("We are waiting on a csr from {email} for {proxy_id} but it is already enrolled. Setting it up for auto resigning");
                        let resign_until = sent + 1.year();
                        let cert = DbCert::Enrolled {
                            email: Some(email.clone()),
                            resign_until: resign_until.clone(),
                            first_insert: ZonedDateTime::now(),
                        };
                        CERTS.insert(&proxy_id, &cert)?;
                        resign_until
                    }
                    DbCert::Enrolled { resign_until, .. } => resign_until.clone(),
                };
                let info = SiteInfo {
                    proxy_id: proxy_id.clone(),
                    email: cert.subject.get_email()?.or(db_cert.get_email()).map(Into::into),
                    proxy_status: ProxyStatus::Registered {
                        online: get_online_status(&proxy_id).await?,
                        resign_until,
                        cert_expires_in: get_ttl(&cert)?
                    },
                };
                anyhow::Ok(info)
            }.map(|res| res.context(err_context))
        })
        .collect::<futures_util::future::JoinAll<_>>()
        .await
        .into_iter()
        .filter_map(|res| match res {
            Ok(ok) => Some(ok),
            Err(e) => {
                tracing::warn!("Failed to get proxy status: {e:#}");
                None
            }
        })
        .collect::<Vec<_>>();
    status.sort_by(|a, b| a.proxy_id.cmp(&b.proxy_id));
    status.extend(CERTS.get_all_pending().into_iter().map(|(proxy_id, cert)| {
        let DbCert::Pending { email, .. } = cert else {
            unreachable!()
        };
        SiteInfo {
            proxy_id,
            email: Some(email),
            proxy_status: ProxyStatus::WaitingOnCsr,
        }
    }));
    Ok(status)
}

async fn get_online_status(proxy_id: &str) -> anyhow::Result<OnlineStatus> {
    static BROKER_CLIENT: LazyLock<Client> = LazyLock::new(Client::new);
    let res = BROKER_CLIENT
        .get(
            CONFIG
                .broker_url
                .join(&format!("/v1/health/proxies/{proxy_id}"))
                .unwrap(),
        )
        .basic_auth("", Some(&CONFIG.broker_monitoring_key))
        .send()
        .await?;
    match res.status() {
        StatusCode::SERVICE_UNAVAILABLE => {
            let system_time: SystemTime = Deserialize::deserialize(
                &res.json::<serde_json::Value>().await?["last_disconnect"],
            )?;
            Ok(OnlineStatus::LastSeen(
                ZonedDateTime::try_from(system_time)?.duration_since(&ZonedDateTime::now()),
            ))
        }
        StatusCode::NOT_FOUND => Ok(OnlineStatus::NeverConnected),
        StatusCode::OK => Ok(OnlineStatus::Online),
        s => anyhow::bail!("Unknown status getting status from {proxy_id}: {s}"),
    }
}

async fn sign_csr(csr: &[u8]) -> anyhow::Result<()> {
    let pem = x509_parser::pem::parse_x509_pem(csr)?.1;
    let csr_info = X509CertificationRequest::from_der(&pem.contents)?.1;
    let cn = csr_info
        .certification_request_info
        .subject
        .iter_common_name()
        .next()
        .ok_or(anyhow!("Cert has no CN"))?
        .as_str()
        .context("Failed to convert CN to string")?;
    VAULT_CLIENT
        .post(CONFIG.vault_url.join(&format!(
            "/v1/{}/sign/{}",
            CONFIG.pki_realm, CONFIG.pki_default_role
        ))?)
        .json(&serde_json::json!({
            "csr": String::from_utf8_lossy(csr),
            "common_name": cn,
            "ttl": format!("{}h", CONFIG.pki_eth_ttl.as_secs() / 60 / 60)
        }))
        .send()
        .await?
        .error_for_status()?;
    tracing::info!("Signed csr for {cn}");
    Ok(())
}

pub async fn register_new_csr(
    email: &str,
    csr: &str,
    expected_proxy_id: &str,
) -> anyhow::Result<()> {
    let pem = x509_parser::pem::parse_x509_pem(csr.as_bytes())?.1;
    let csr_info = X509CertificationRequest::from_der(&pem.contents)?.1;
    let cn = csr_info.certification_request_info.subject.get_cn()?;
    anyhow::ensure!(
        cn == expected_proxy_id,
        "CSR was supposed to be for {expected_proxy_id} but has CN {cn}"
    );
    let proxy_name = cn.split_once('.').ok_or(anyhow!("Invalid proxy id"))?.0;
    let Ok(mut file) =
        tokio::fs::File::create_new(CONFIG.csr_dir.join(&format!("{proxy_name}.csr"))).await
    else {
        bail!("Csr for {cn} already exists");
    };
    file.write_all(csr.as_bytes()).await?;
    file.flush().await?;
    CERTS.insert(
        cn,
        &DbCert::Enrolled {
            email: Some(email.into()),
            resign_until: &ZonedDateTime::now() + 1.year(),
            first_insert: ZonedDateTime::now(),
        },
    )?;
    sign_csr(csr.as_bytes()).await?;
    update_expiration_queue().await?;
    Ok(())
}

pub async fn remove_site(proxy_id: &str) -> anyhow::Result<()> {
    if let Some(DbCert::Pending { .. }) = CERTS.remove(proxy_id).await? {
        return Ok(());
    };
    let proxy_name = proxy_id
        .split_once('.')
        .ok_or(anyhow!("Invalid proxy id"))?
        .0;
    let old_dir = CONFIG.csr_dir.join("old");
    tokio::fs::create_dir_all(&old_dir).await?;
    let csr_file = CONFIG.csr_dir.join(format!("{proxy_name}.csr"));
    tokio::fs::copy(&csr_file, old_dir.join(format!("{proxy_name}.csr"))).await?;
    tokio::fs::remove_file(csr_file).await?;
    let pems = get_all_vault_pems().await?;
    for pem in pems {
        let Ok(cert) = pem.parse_x509() else {
            continue;
        };
        let Ok(cn) = cert.subject.get_cn() else {
            continue;
        };
        if cn == proxy_id {
            let serial = cert.raw_serial_as_string();
            if let Err(e) = revoke_serial(&serial).await {
                tracing::warn!("Failed to revoke cert {serial} from {proxy_id}: {e:#}");
            }
        }
    }
    update_expiration_queue().await?;
    Ok(())
}

#[tracing::instrument]
pub fn update_email(proxy_id: &str, new_email: String) -> anyhow::Result<()> {
    let Some(cert) = CERTS.get(proxy_id)? else {
        bail!("Certificate not found");
    };
    let new_cert = match cert {
        DbCert::Pending { sent, otp, .. } => DbCert::Pending {
            email: new_email,
            sent,
            otp,
        },
        DbCert::Enrolled {
            resign_until,
            first_insert,
            ..
        } => DbCert::Enrolled {
            email: Some(new_email),
            resign_until,
            first_insert,
        },
    };
    CERTS.insert(proxy_id, &new_cert)?;
    Ok(())
}

#[tracing::instrument]
pub fn extend_validity(proxy_id: &str) -> anyhow::Result<()> {
    let Some(cert) = CERTS.get(proxy_id)? else {
        bail!("Certificate not found");
    };
    let DbCert::Enrolled {
        email,
        resign_until,
        first_insert,
    } = cert
    else {
        tracing::warn!("Cannot extend validity of a pending certificate");
        return Ok(());
    };
    CERTS.insert(
        proxy_id,
        &DbCert::Enrolled {
            email,
            resign_until: &resign_until + 6.months(),
            first_insert,
        },
    )?;
    Ok(())
}

async fn revoke_serial(serial: &str) -> anyhow::Result<()> {
    VAULT_CLIENT
        .post(
            CONFIG
                .vault_url
                .join(&format!("/v1/{}/revoke", CONFIG.pki_realm))?,
        )
        .json(&serde_json::json!({
            "serial_number": serial
        }))
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

#[tracing::instrument(err)]
pub async fn invite_site(email: &str, site_id: &str) -> anyhow::Result<Option<String>> {
    let proxy_id = format!("{site_id}.{}", CONFIG.broker_id);
    let token = match CERTS.get(&proxy_id)? {
        Some(DbCert::Pending { otp, .. }) => otp,
        Some(DbCert::Enrolled { .. }) => bail!("Site {site_id} is already enrolled"),
        None => generate_secret::<16>(),
    };
    if let Some(smtp_url) = &CONFIG.smtp_url {
        static EMAIL_CLIENT: OnceLock<lettre::AsyncSmtpTransport<lettre::Tokio1Executor>> =
            OnceLock::new();
        let client = EMAIL_CLIENT.get_or_init(|| {
            lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::from_url(&smtp_url.to_string())
                .expect("Failed to build email client")
                .build()
        });
        let user_name = smtp_url.username();
        let from = format!(
            "{}@{}",
            user_name.is_empty().then_some("beam").unwrap_or(user_name),
            smtp_url.host_str().unwrap()
        )
        .parse()?;
        let mail = Message::builder()
            .to(email.parse()?)
            .from(from)
            .body(format_email(&token, site_id))?;
        let res = client.send(mail).await?;
        tracing::debug!(?res);
    }
    CERTS.insert(
        &proxy_id,
        &DbCert::Pending {
            email: email.into(),
            sent: ZonedDateTime::now(),
            otp: token.clone(),
        },
    )?;
    if CONFIG.smtp_url.is_none() {
        Ok(Some(token))
    } else {
        Ok(None)
    }
}

fn format_email(token: &str, site_id: &str) -> String {
    CONFIG
        .email_template
        .replace("SITE_ID", site_id)
        .replace("URL", &CONFIG.public_base_url.to_string())
        .replace("TOKEN", token)
}

pub trait CertExt {
    fn get_cn(&self) -> anyhow::Result<&str>;
    fn get_email(&self) -> anyhow::Result<Option<&str>>;
}

fn get_ttl(cert: &X509Certificate) -> anyhow::Result<Span> {
    let ts = jiff::Timestamp::from_second(cert.validity.not_after.timestamp())?;
    Ok(Span::try_from(ts - jiff::Timestamp::now())?)
}

impl CertExt for X509Name<'_> {
    fn get_cn(&self) -> anyhow::Result<&str> {
        self.iter_common_name()
            .next()
            .ok_or(anyhow!("Cert has no CN"))?
            .as_str()
            .context("Failed to convert CN to string")
    }

    fn get_email(&self) -> anyhow::Result<Option<&str>> {
        self.iter_email()
            .next()
            .map(|mail| mail.as_str())
            .transpose()
            .context("Failed to convert email to string")
    }
}

pub fn generate_secret<const N: usize>() -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                            abcdefghijklmnopqrstuvwxyz\
                            0123456789)(*&^%#@!~";
    (0..N)
        .map(|_| {
            let idx = rand::rng().random_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

mod submit {
    use constant_time_eq::constant_time_eq;

    use axum::{
        Form,
        http::{HeaderMap, StatusCode, header::ACCEPT},
        response::{Html, IntoResponse},
    };

    use super::*;

    pub async fn submit_csr_page() -> Html<&'static str> {
        Html(include_str!("../submit.html"))
    }

    #[derive(Deserialize)]
    pub struct SubmitForm {
        csr: String,
        token: String,
    }

    fn wants_html(headers: &HeaderMap) -> bool {
        headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|accept| accept.contains("text/html"))
    }

    fn already_enrolled(csr: &str) -> anyhow::Result<bool> {
        let pem = x509_parser::pem::parse_x509_pem(csr.as_bytes())?.1;
        let csr_info = X509CertificationRequest::from_der(&pem.contents)?.1;
        let cn = csr_info.certification_request_info.subject.get_cn()?;
        Ok(CERTS.0.contains_key(cn)?)
    }

    pub async fn submit_handler(headers: HeaderMap, form: Form<SubmitForm>) -> impl IntoResponse {
        let html = wants_html(&headers);
        let Some((expected_proxy_id, email)) = CERTS
            .get_all_pending()
            .into_iter()
            .find_map(|(proxy_id, cert)| {
                matches!(cert, DbCert::Pending { ref otp, .. } if constant_time_eq(otp.as_bytes(), form.token.as_bytes()))
                    .then_some((proxy_id, cert.get_email()?.to_owned()))
            })
        else {
            return if already_enrolled(&form.csr).unwrap_or_default() {
                (StatusCode::OK, message("Site is already enrolled", html))
            } else {
                (StatusCode::UNAUTHORIZED, message("Invalid token or no pending registration found", html))
            };
        };
        if let Err(e) = register_new_csr(&email, &form.csr, &expected_proxy_id).await {
            tracing::error!("Failed to register CSR: {e:#?}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                message(&format!("Failed to register CSR: {e:#}"), html),
            );
        }
        (
            StatusCode::OK,
            message(
                &format!(
                    "Successfully registered CSR for {expected_proxy_id} with email {email}. You can now start the bridgehead."
                ),
                html,
            ),
        )
    }

    fn message(inner: &str, html: bool) -> Result<Html<String>, String> {
        if html {
            Ok(Html(format!(
                r#"<head><style>body {{display: flex; align-items: center; justify-content: center; font-size: 50px; }} div {{ width: 50%; text-align: center }}</style></head><body><div>{inner}</div></body>"#
            )))
        } else {
            Err(inner.to_owned())
        }
    }
}

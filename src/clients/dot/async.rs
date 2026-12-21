use crate::Message;
use crate::clients::common::framing::encode_tcp_frame;
use crate::clients::common::stats::WireResponseBuilder;
use crate::clients::common::timeouts::with_timeout;
use crate::clients::{AsyncExchanger, WireResponse};
use async_trait::async_trait;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// Default Google Public DNS-over-TLS endpoint (`dns.google:853`).
pub const GOOGLE: &str = "dns.google:853";
/// Default Cloudflare DNS-over-TLS endpoint (`cloudflare-dns.com:853`).
pub const CLOUDFLARE: &str = "cloudflare-dns.com:853";

/// An asynchronous DNS-over-TLS (DoT) client.
///
/// This is a low-level client: it sends one query to one server and returns the
/// response. It does not retry or fail over between servers. DoT uses the same
/// two-byte length-prefixed framing as DNS over TCP, carried inside a TLS
/// connection, so responses are not truncated.
///
/// The connection target and the TLS server name are independent, so a client
/// can connect straight to an address without a bootstrap DNS lookup. See
/// [`Client::try_new`] and [`Client::try_from_host_port`].
///
/// Exchanges are serialized across tasks. The TLS connection is reused across
/// exchanges, and discarded on failure.
///
/// # Example
///
/// ```rust,no_run
/// use rustdns::clients::AsyncExchanger;
/// use rustdns::clients::dot::Client;
/// use rustdns::types::*;
///
/// #[tokio::main]
/// async fn main() -> Result<(), rustdns::Error> {
///     let mut query = Message::default();
///     query.try_add_question("bramp.net", Type::A, Class::Internet)?;
///
///     // No bootstrap lookup: the address is given, the name only validates TLS.
///     let client = Client::try_new("dns.google", "8.8.8.8:853".parse().unwrap())?;
///     let response = client.exchange(&query).await?;
///
///     println!("{}", response);
///     Ok(())
/// }
/// ```
///
/// See [RFC 7858].
///
/// See the `clients` module docs for the `try_new`/`try_from_host_port` convention.
///
/// [RFC 7858]: https://datatracker.ietf.org/doc/html/rfc7858
pub struct Client {
    /// TLS server name used for SNI and certificate validation.
    server_name: String,

    /// The DNS server this client queries.
    server: SocketAddr,

    /// Maximum time allowed to establish the TCP connection before TLS starts.
    /// Defaults to five seconds.
    connect_timeout: Duration,

    /// Maximum time allowed to read a framed response. Defaults to five seconds.
    read_timeout: Duration,

    /// Maximum time allowed to write a framed query. Defaults to five seconds.
    write_timeout: Duration,

    /// TLS configuration using WebPKI root certificates.
    connector: TlsConnector,

    /// Lazily created TLS connection, reused across exchanges.
    // TODO(multiplexing): Moving from a serialized `Mutex<Option<TlsStream>>` to a background
    // reader/writer task with an in-flight query map (`HashMap<u16, oneshot::Sender<Message>>`)
    // will allow full pipelining under RFC 7766 §6.2.1.1 without locking across the entire RTT.
    connection: tokio::sync::Mutex<Option<TlsStream<tokio::net::TcpStream>>>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("server_name", &self.server_name)
            .field("server", &self.server)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Creates a DoT client for `server`, validating its certificate against
    /// `server_name`.
    ///
    /// The two are independent: `server` is where to connect, and
    /// `server_name` is the name the certificate must be valid for. Passing an
    /// address directly avoids the bootstrap DNS lookup that resolving a
    /// hostname would require.
    ///
    /// # Errors
    ///
    /// Returns an error if `server_name` is not valid for TLS validation.
    pub fn try_new(server_name: &str, server: SocketAddr) -> Result<Self, crate::Error> {
        validate_server_name(server_name)?;

        Ok(Self {
            server_name: server_name.to_string(),
            server,
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            connector: TlsConnector::from(new_tls_config()),
            connection: tokio::sync::Mutex::new(None),
        })
    }

    /// Returns the server this client queries.
    pub fn server(&self) -> SocketAddr {
        self.server
    }

    /// Returns the TLS server name used for certificate validation.
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Creates a DoT client from a `host:port` string, using the host for both
    /// the address lookup and TLS validation.
    ///
    /// This resolves `server` with the system resolver, which is a bootstrap
    /// dependency: it must not be served by the resolver this client is being
    /// built for. Prefer [`Client::try_new`] when the address is already known.
    ///
    /// # Errors
    ///
    /// Returns an error if `server` is not a `host:port` string with a valid
    /// TLS server name, or resolution fails or produces no addresses.
    pub async fn try_from_host_port(server: &str) -> Result<Self, crate::Error> {
        let server_name = server_name_from_addr(server)?;
        let address = tokio::net::lookup_host(server)
            .await?
            .next()
            .ok_or_else(|| crate::Error::NoAddressesFound {
                server: server.to_string(),
            })?;

        Self::try_new(&server_name, address)
    }

    /// Sets the maximum time allowed to establish the TCP connection before TLS starts.
    pub fn set_connect_timeout(&mut self, timeout: Duration) {
        self.connect_timeout = timeout;
    }

    /// Sets the timeout for reading a response.
    pub fn set_read_timeout(&mut self, timeout: Duration) {
        self.read_timeout = timeout;
    }

    /// Sets the timeout for writing a query.
    pub fn set_write_timeout(&mut self, timeout: Duration) {
        self.write_timeout = timeout;
    }

    async fn connect(&self) -> Result<TlsStream<tokio::net::TcpStream>, crate::Error> {
        // TODO Are there other properties we should set on the connector? For example, `set_nodelay` or `set_keepalive`.

        let server_name = ServerName::try_from(self.server_name.clone()).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid DoT server name: {error}"),
            )
        })?;

        log::trace!("DoT target={} sni={}", self.server, self.server_name);
        let stream = with_timeout(self.connect_timeout, "DoT connect timed out", async {
            let stream = tokio::net::TcpStream::connect(self.server).await?;
            stream.set_nodelay(true)?;
            let stream = self.connector.connect(server_name, stream).await?;
            Ok(stream)
        })
        .await?;

        log::trace!("DoT TLS connected peer={}", self.server);
        Ok(stream)
    }
}

#[async_trait]
impl AsyncExchanger for Client {
    /// Sends one DNS query and returns its response.
    ///
    /// The connection is discarded after any I/O, TLS, framing, or parsing
    /// error; the failed query is not retried.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection, TLS handshake, exchange, or response
    /// parsing fails.
    async fn exchange(&self, query: &Message) -> Result<WireResponse, crate::Error> {
        let mut connection = self.connection.lock().await;
        if connection.is_none() {
            *connection = Some(self.connect().await?);
        }

        let read_timeout = self.read_timeout;
        let write_timeout = self.write_timeout;
        let server = self.server;
        let channel_security = self.channel_security();
        let server_name = self.server_name.clone();

        let result: io::Result<WireResponse> = async {
            let stream = connection.as_mut().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "DoT connection unavailable")
            })?;

            let message = query.to_vec()?;
            let frame = encode_tcp_frame(&message)?;
            let builder = WireResponseBuilder::start(frame.len());

            log::trace!("DoT sending {} bytes to {}", frame.len(), self.server);
            with_timeout(write_timeout, "DoT write timed out", async {
                stream.write_all(&frame).await?;
                stream.flush().await
            })
            .await?;

            let response = with_timeout(read_timeout, "DoT read timed out", async {
                let length = stream.read_u16().await?;
                log::trace!("DoT response length prefix={length}");
                let mut response = vec![0; length.into()];
                stream.read_exact(&mut response).await?;
                Ok(response)
            })
            .await?;
            log::trace!(
                "DoT received {} bytes from {}",
                response.len() + 2,
                self.server
            );

            let message = Message::from_slice(&response)?;
            let (_, conn) = stream.get_ref();
            let tls_info = super::tls_info_from_connection(conn, Some(&server_name));

            Ok(builder.finish(
                message,
                Some(server),
                response.len() + 2,
                channel_security,
                tls_info,
            ))
        }
        .await;

        match result {
            Ok(response) => Ok(response),
            Err(error) => {
                log::trace!("DoT discarding connection after error: {error}");
                *connection = None;
                Err(error.into())
            }
        }
    }

    fn endpoint(&self) -> Arc<str> {
        format!("tls://{}:{}", self.server_name, self.server.port()).into()
    }

    fn channel_security(&self) -> crate::types::ChannelSecurity {
        crate::types::ChannelSecurity::Encrypted
    }
}

/// Checks that `server_name` can be used for TLS SNI and certificate validation.
pub(crate) fn validate_server_name(server_name: &str) -> Result<(), crate::Error> {
    ServerName::try_from(server_name.to_string())
        .map(|_| ())
        .map_err(|error| crate::Error::InvalidTlsServerName {
            server_name: server_name.to_string(),
            reason: error.to_string(),
        })
}

/// Extracts the TLS server name from a `host:port` string.
/// TODO Should this use a standard library parser instead of splitting on `:`? It would be nice to support IPv6 addresses in brackets.
pub(crate) fn server_name_from_addr(server: &str) -> Result<String, crate::Error> {
    let server = server.trim();
    let host = server
        .rsplit_once(':')
        .map(|(host, _)| host)
        .ok_or_else(|| crate::Error::MissingDotPort {
            endpoint: server.to_string(),
        })?;
    let host = host.trim_start_matches('[').trim_end_matches(']');

    if host.is_empty() {
        return Err(crate::Error::MissingDotHost {
            endpoint: server.to_string(),
        });
    }

    if host.parse::<IpAddr>().is_ok() {
        return Err(crate::Error::DotIpAddressRequiresServerName {
            host: host.to_string(),
        });
    }

    validate_server_name(host)?;
    Ok(host.to_string())
}

/// Builds a TLS client configuration using the WebPKI root certificates.
pub(crate) fn new_tls_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    #[allow(deprecated)]
    // rustls 0.23.48+ deprecates ring::default_provider in favor of post-quantum providers; keep ring for now.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address() -> SocketAddr {
        "8.8.8.8:853".parse().expect("valid address")
    }

    #[test]
    fn rejects_invalid_server_name() {
        assert!(Client::try_new("not a valid server name", address()).is_err());
    }

    #[test]
    fn accepts_an_address_with_an_explicit_server_name() {
        let client = Client::try_new("dns.google", address()).expect("create DoT client");
        assert_eq!(client.server_name, "dns.google");
        assert_eq!(client.server, address());
    }

    #[test]
    fn server_name_extraction_rejects_missing_port_and_ip_addresses() {
        assert!(server_name_from_addr("dns.google").is_err());
        assert!(server_name_from_addr("8.8.8.8:853").is_err());
        assert!(server_name_from_addr("[2001:4860:4860::8888]:853").is_err());
    }
}

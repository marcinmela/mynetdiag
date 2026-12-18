//! System proxy configuration (DESIGN §7 A5): HTTP, HTTPS and SOCKS proxies, PAC and WPAD.
//!
//! macOS: `scutil --proxy` prints the dictionary that `SCDynamicStoreCopyProxies` returns.
//! Windows (WinINet, WinHTTP) and Linux (environment, desktop settings) come in S23 and S24.

use serde::Serialize;

/// One configured proxy server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProxyServer {
    pub host: String,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ProxyConfig {
    pub http: Option<ProxyServer>,
    pub https: Option<ProxyServer>,
    pub socks: Option<ProxyServer>,
    /// Proxy auto-configuration (PAC) file URL, when enabled.
    pub pac_url: Option<String>,
    /// Web Proxy Auto-Discovery (WPAD) is on.
    pub auto_discovery: bool,
    /// Hosts and domains that bypass the proxies.
    pub exceptions: Vec<String>,
    pub exclude_simple_hostnames: bool,
}

impl ProxyConfig {
    /// Whether any proxy, PAC file or auto-discovery is active.
    pub fn any(&self) -> bool {
        self.http.is_some()
            || self.https.is_some()
            || self.socks.is_some()
            || self.pac_url.is_some()
            || self.auto_discovery
    }
}

/// Parses `scutil --proxy`.
pub fn parse_scutil_proxy(text: &str) -> ProxyConfig {
    let mut values = std::collections::HashMap::new();
    let mut exceptions = Vec::new();
    let mut depth = 0usize;
    let mut in_exceptions = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "}" {
            depth = depth.saturating_sub(1);
            if depth <= 1 {
                in_exceptions = false;
            }
            continue;
        }
        let Some((key, value)) = line.split_once(" : ") else {
            if line.ends_with('{') {
                depth += 1;
            }
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if value.ends_with('{') {
            depth += 1;
            in_exceptions = depth == 2 && key == "ExceptionsList";
            continue;
        }
        if in_exceptions {
            exceptions.push(value.to_owned());
        } else if depth == 1 {
            values.insert(key.to_owned(), value.to_owned());
        }
    }
    let enabled = |key: &str| values.get(key).is_some_and(|v| v == "1");
    let server = |prefix: &str| {
        if !enabled(&format!("{prefix}Enable")) {
            return None;
        }
        Some(ProxyServer {
            host: values.get(&format!("{prefix}Proxy"))?.clone(),
            port: values
                .get(&format!("{prefix}Port"))
                .and_then(|p| p.parse().ok()),
        })
    };
    ProxyConfig {
        http: server("HTTP"),
        https: server("HTTPS"),
        socks: server("SOCKS"),
        pac_url: enabled("ProxyAutoConfigEnable")
            .then(|| values.get("ProxyAutoConfigURLString").cloned())
            .flatten(),
        auto_discovery: enabled("ProxyAutoDiscoveryEnable"),
        exceptions,
        exclude_simple_hostnames: enabled("ExcludeSimpleHostnames"),
    }
}

/// Reads the configuration (macOS).
#[cfg(target_os = "macos")]
pub fn read() -> Result<ProxyConfig, String> {
    crate::process::run(
        "/usr/sbin/scutil",
        &["--proxy"],
        crate::process::TOOL_TIMEOUT,
    )
    .map(|text| parse_scutil_proxy(&text))
    .map_err(|e| format!("scutil --proxy: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_proxy() {
        let text = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  FTPPassive : 1\n}\n";
        let c = parse_scutil_proxy(text);
        assert!(!c.any());
        assert_eq!(c.exceptions, ["*.local", "169.254/16"]);
    }

    #[test]
    fn proxies_pac_and_wpad() {
        let text = "\
<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
  }
  ExcludeSimpleHostnames : 1
  HTTPEnable : 1
  HTTPPort : 3128
  HTTPProxy : proxy.example.com
  HTTPSEnable : 0
  HTTPSPort : 3129
  HTTPSProxy : proxy.example.com
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://wpad.example.com/proxy.pac
  ProxyAutoDiscoveryEnable : 1
  SOCKSEnable : 1
  SOCKSProxy : 192.0.2.8
  __SCOPED__ : <dictionary> {
    en0 : <dictionary> {
      HTTPEnable : 1
      HTTPProxy : scoped.example.com
    }
  }
}
";
        let c = parse_scutil_proxy(text);
        assert!(c.any());
        assert_eq!(
            c.http,
            Some(ProxyServer {
                host: "proxy.example.com".into(),
                port: Some(3128)
            })
        );
        assert_eq!(c.https, None, "disabled");
        assert_eq!(
            c.socks,
            Some(ProxyServer {
                host: "192.0.2.8".into(),
                port: None
            })
        );
        assert_eq!(
            c.pac_url.as_deref(),
            Some("http://wpad.example.com/proxy.pac")
        );
        assert!(c.auto_discovery);
        assert!(c.exclude_simple_hostnames);
        assert_eq!(c.exceptions, ["*.local"]);
    }

    #[test]
    fn empty_input() {
        assert_eq!(parse_scutil_proxy(""), ProxyConfig::default());
    }
}

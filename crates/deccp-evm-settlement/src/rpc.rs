//! Real Ethereum JSON-RPC 2.0 client (reusing pooled HTTP connections) and
//! concurrent M-of-N multi-RPC quorum verifier with redacted error diagnostics.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{json, Value};

use crate::{EvmAddress, EvmSettlementError};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EvmLog {
    pub address: EvmAddress,
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
    pub log_index: u64,
    pub removed: bool,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EvmTxReceipt {
    pub tx_hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub block_number: u64,
    pub status: u64,
    pub logs: Vec<EvmLog>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EvmBlockHeader {
    pub number: u64,
    pub hash: [u8; 32],
    pub timestamp: u64,
}

/// Redacted operational diagnostic summary when an M-of-N RPC quorum fails.
/// Never contains endpoint URLs, headers, or API credentials.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RpcQuorumReport {
    pub method: String,
    pub threshold: usize,
    pub total_endpoints: usize,
    pub transport_errors: usize,
    pub decode_errors: usize,
    pub rpc_errors: usize,
    pub distinct_answers: usize,
    pub max_agreement: usize,
}

/// Abstract read-only EVM JSON-RPC endpoint (DIP boundary).
pub trait EvmRpcEndpoint: Send + Sync {
    fn endpoint_name(&self) -> &str;
    fn chain_id(&self) -> Result<u64, EvmSettlementError>;
    fn block_by_tag(&self, tag: &str) -> Result<EvmBlockHeader, EvmSettlementError>;
    fn block_by_number(&self, number: u64) -> Result<EvmBlockHeader, EvmSettlementError>;
    fn transaction_receipt(
        &self,
        tx_hash: [u8; 32],
    ) -> Result<Option<EvmTxReceipt>, EvmSettlementError>;

    /// Executes a stateless `eth_call` preflight simulation against `"latest"`
    /// state before broadcasting a settlement transaction.
    fn eth_call(&self, _to: EvmAddress, _calldata: &[u8]) -> Result<Vec<u8>, EvmSettlementError> {
        Err(EvmSettlementError::RpcError(
            "eth_call not implemented by endpoint".into(),
        ))
    }
}

/// Real HTTP/HTTPS Ethereum JSON-RPC 2.0 client reusing a single `ureq::Agent`.
#[derive(Clone)]
pub struct HttpJsonRpcClient {
    url: String,
    agent: ureq::Agent,
}

impl std::fmt::Debug for HttpJsonRpcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpJsonRpcClient")
            .field("url", &"<redacted>")
            .finish()
    }
}

impl HttpJsonRpcClient {
    pub fn new(url: impl Into<String>) -> Result<Self, EvmSettlementError> {
        Self::with_timeout(url, Duration::from_secs(15))
    }

    pub fn with_timeout(
        url: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, EvmSettlementError> {
        let url = url.into();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(EvmSettlementError::InvalidRpcConfig);
        }
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(timeout)
            .timeout_read(timeout)
            .timeout_write(timeout)
            .build();
        Ok(Self { url, agent })
    }

    /// Public raw JSON-RPC call helper reusing the pooled `ureq::Agent`.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, EvmSettlementError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self
            .agent
            .post(&self.url)
            .set("Content-Type", "application/json")
            .send_json(body)
            .map_err(|e| EvmSettlementError::RpcTransport(e.to_string()))?;
        let parsed: Value = resp
            .into_json()
            .map_err(|e| EvmSettlementError::RpcDecode(e.to_string()))?;
        if let Some(err) = parsed.get("error") {
            return Err(EvmSettlementError::RpcError(err.to_string()));
        }
        parsed
            .get("result")
            .cloned()
            .ok_or_else(|| EvmSettlementError::RpcDecode("missing JSON-RPC result".into()))
    }
}

impl EvmRpcEndpoint for HttpJsonRpcClient {
    fn endpoint_name(&self) -> &str {
        &self.url
    }

    fn chain_id(&self) -> Result<u64, EvmSettlementError> {
        let val = self.call("eth_chainId", json!([]))?;
        parse_hex_u64(val.as_str().ok_or_else(|| {
            EvmSettlementError::RpcDecode("eth_chainId is not a hex string".into())
        })?)
    }

    fn block_by_tag(&self, tag: &str) -> Result<EvmBlockHeader, EvmSettlementError> {
        let val = self.call("eth_getBlockByNumber", json!([tag, false]))?;
        parse_block_header(&val)
    }

    fn block_by_number(&self, number: u64) -> Result<EvmBlockHeader, EvmSettlementError> {
        let tag = format!("0x{number:x}");
        self.block_by_tag(&tag)
    }

    fn transaction_receipt(
        &self,
        tx_hash: [u8; 32],
    ) -> Result<Option<EvmTxReceipt>, EvmSettlementError> {
        let hash_hex = format!("0x{}", hex::encode(tx_hash));
        let val = self.call("eth_getTransactionReceipt", json!([hash_hex]))?;
        if val.is_null() {
            return Ok(None);
        }
        parse_tx_receipt(&val).map(Some)
    }

    fn eth_call(&self, to: EvmAddress, calldata: &[u8]) -> Result<Vec<u8>, EvmSettlementError> {
        let to_hex = format!("0x{}", hex::encode(to));
        let data_hex = format!("0x{}", hex::encode(calldata));
        let val = self.call(
            "eth_call",
            json!([{ "to": to_hex, "data": data_hex }, "latest"]),
        )?;
        let s = val
            .as_str()
            .ok_or_else(|| EvmSettlementError::RpcDecode("eth_call result not string".into()))?;
        parse_hex_bytes(s)
    }
}

/// Concurrent M-of-N RPC quorum wrapper: queries all endpoints in parallel and
/// accepts a value only when at least `threshold` endpoints agree byte-for-byte.
pub struct MultiRpcQuorumClient {
    endpoints: Vec<Box<dyn EvmRpcEndpoint>>,
    threshold: usize,
}

impl MultiRpcQuorumClient {
    pub fn new(
        endpoints: Vec<Box<dyn EvmRpcEndpoint>>,
        threshold: usize,
    ) -> Result<Self, EvmSettlementError> {
        if endpoints.is_empty() || threshold == 0 || threshold > endpoints.len() {
            return Err(EvmSettlementError::InvalidRpcConfig);
        }
        Ok(Self {
            endpoints,
            threshold,
        })
    }

    pub fn from_urls(urls: &[String], threshold: usize) -> Result<Self, EvmSettlementError> {
        let mut endpoints: Vec<Box<dyn EvmRpcEndpoint>> = Vec::with_capacity(urls.len());
        for url in urls {
            endpoints.push(Box::new(HttpJsonRpcClient::new(url.clone())?));
        }
        Self::new(endpoints, threshold)
    }

    fn consensus<T, F>(&self, method: &str, query: F) -> Result<T, EvmSettlementError>
    where
        T: Ord + Clone + Send,
        F: Fn(&dyn EvmRpcEndpoint) -> Result<T, EvmSettlementError> + Sync,
    {
        let results: Vec<Result<T, EvmSettlementError>> = std::thread::scope(|scope| {
            let handles: Vec<_> = self
                .endpoints
                .iter()
                .map(|ep| {
                    let ep_ref = ep.as_ref();
                    let q = &query;
                    scope.spawn(move || q(ep_ref))
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        Err(EvmSettlementError::RpcTransport("worker panicked".into()))
                    })
                })
                .collect()
        });

        let mut counts: BTreeMap<T, usize> = BTreeMap::new();
        let mut transport_errors = 0usize;
        let mut decode_errors = 0usize;
        let mut rpc_errors = 0usize;

        for outcome in results {
            match outcome {
                Ok(value) => {
                    *counts.entry(value).or_insert(0) += 1;
                }
                Err(EvmSettlementError::RpcTransport(_)) => transport_errors += 1,
                Err(EvmSettlementError::RpcDecode(_)) => decode_errors += 1,
                Err(_) => rpc_errors += 1,
            }
        }

        let mut max_agreement = 0usize;
        for (value, count) in &counts {
            if *count > max_agreement {
                max_agreement = *count;
            }
            if *count >= self.threshold {
                return Ok(value.clone());
            }
        }

        Err(EvmSettlementError::RpcQuorumNotMet(RpcQuorumReport {
            method: method.into(),
            threshold: self.threshold,
            total_endpoints: self.endpoints.len(),
            transport_errors,
            decode_errors,
            rpc_errors,
            distinct_answers: counts.len(),
            max_agreement,
        }))
    }

    pub fn chain_id(&self) -> Result<u64, EvmSettlementError> {
        self.consensus("eth_chainId", |ep| ep.chain_id())
    }

    pub fn block_by_tag(&self, tag: &str) -> Result<EvmBlockHeader, EvmSettlementError> {
        self.consensus(&format!("eth_getBlockByNumber({tag})"), |ep| {
            ep.block_by_tag(tag)
        })
    }

    pub fn block_by_number(&self, number: u64) -> Result<EvmBlockHeader, EvmSettlementError> {
        self.consensus("eth_getBlockByNumber(num)", |ep| ep.block_by_number(number))
    }

    pub fn transaction_receipt(
        &self,
        tx_hash: [u8; 32],
    ) -> Result<Option<EvmTxReceipt>, EvmSettlementError> {
        self.consensus("eth_getTransactionReceipt", |ep| {
            ep.transaction_receipt(tx_hash)
        })
    }
}

pub fn parse_hex_u64(s: &str) -> Result<u64, EvmSettlementError> {
    let stripped = s
        .strip_prefix("0x")
        .ok_or_else(|| EvmSettlementError::RpcDecode("missing 0x prefix".into()))?;
    u64::from_str_radix(stripped, 16).map_err(|e| EvmSettlementError::RpcDecode(e.to_string()))
}

pub fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, EvmSettlementError> {
    let stripped = s
        .strip_prefix("0x")
        .ok_or_else(|| EvmSettlementError::RpcDecode("missing 0x prefix".into()))?;
    if stripped.is_empty() {
        return Ok(Vec::new());
    }
    hex::decode(stripped).map_err(|e| EvmSettlementError::RpcDecode(e.to_string()))
}

pub fn parse_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], EvmSettlementError> {
    let bytes = parse_hex_bytes(s)?;
    bytes
        .try_into()
        .map_err(|_| EvmSettlementError::RpcDecode(format!("expected {N} hex bytes")))
}

fn field_str<'a>(obj: &'a Value, name: &str) -> Result<&'a str, EvmSettlementError> {
    obj.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| EvmSettlementError::RpcDecode(format!("missing string field {name}")))
}

fn parse_block_header(val: &Value) -> Result<EvmBlockHeader, EvmSettlementError> {
    if val.is_null() {
        return Err(EvmSettlementError::RpcDecode("null block header".into()));
    }
    Ok(EvmBlockHeader {
        number: parse_hex_u64(field_str(val, "number")?)?,
        hash: parse_hex_fixed::<32>(field_str(val, "hash")?)?,
        timestamp: parse_hex_u64(field_str(val, "timestamp")?)?,
    })
}

fn parse_tx_receipt(val: &Value) -> Result<EvmTxReceipt, EvmSettlementError> {
    let logs_val = val
        .get("logs")
        .and_then(Value::as_array)
        .ok_or_else(|| EvmSettlementError::RpcDecode("missing logs array".into()))?;
    let mut logs = Vec::with_capacity(logs_val.len());
    for entry in logs_val {
        let topics_val = entry
            .get("topics")
            .and_then(Value::as_array)
            .ok_or_else(|| EvmSettlementError::RpcDecode("missing log topics".into()))?;
        let mut topics = Vec::with_capacity(topics_val.len());
        for t in topics_val {
            let s = t
                .as_str()
                .ok_or_else(|| EvmSettlementError::RpcDecode("topic is not a string".into()))?;
            topics.push(parse_hex_fixed::<32>(s)?);
        }
        let removed = entry
            .get("removed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        logs.push(EvmLog {
            address: parse_hex_fixed::<20>(field_str(entry, "address")?)?,
            topics,
            data: parse_hex_bytes(field_str(entry, "data")?)?,
            log_index: parse_hex_u64(field_str(entry, "logIndex")?)?,
            removed,
        });
    }
    Ok(EvmTxReceipt {
        tx_hash: parse_hex_fixed::<32>(field_str(val, "transactionHash")?)?,
        block_hash: parse_hex_fixed::<32>(field_str(val, "blockHash")?)?,
        block_number: parse_hex_u64(field_str(val, "blockNumber")?)?,
        status: parse_hex_u64(field_str(val, "status")?)?,
        logs,
    })
}

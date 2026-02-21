use std::collections::HashMap;

use tonic::transport::Channel;
use tracing::debug;

use crate::aggregation::Flow;

pub mod proto {
    tonic::include_proto!("astraea");
}

use proto::astraea_service_client::AstraeaServiceClient;
use proto::*;

pub struct AstraeaClient {
    client: AstraeaServiceClient<Channel>,
    ip_cache: HashMap<String, u64>,
}

impl AstraeaClient {
    pub async fn connect(host: &str, port: u16) -> Result<Self, Box<dyn std::error::Error>> {
        let addr = format!("http://{}:{}", host, port);
        let client = AstraeaServiceClient::connect(addr).await?;
        Ok(Self {
            client,
            ip_cache: HashMap::new(),
        })
    }

    /// Get or create a node for an IP address. Returns the node ID.
    async fn get_or_create_ip_node(&mut self, ip: &str) -> Result<u64, Box<dyn std::error::Error>> {
        if let Some(&id) = self.ip_cache.get(ip) {
            return Ok(id);
        }

        let props = serde_json::json!({ "ip": ip });
        let request = CreateNodeRequest {
            labels: vec!["IPAddress".to_string()],
            properties_json: props.to_string(),
            embedding: Vec::new(),
        };

        let response = self.client.create_node(request).await?.into_inner();
        if !response.success {
            return Err(format!("CreateNode failed: {}", response.error).into());
        }

        let result: serde_json::Value = serde_json::from_str(&response.result_json)?;
        let node_id = result["node_id"]
            .as_u64()
            .ok_or("Missing node_id in response")?;

        self.ip_cache.insert(ip.to_string(), node_id);
        debug!(ip = ip, node_id = node_id, "Created IP node");
        Ok(node_id)
    }

    /// Create an edge representing a flow between two IP nodes.
    async fn create_flow_edge(&mut self, flow: &Flow) -> Result<(), Box<dyn std::error::Error>> {
        let src_id = self.get_or_create_ip_node(&flow.src_ip).await?;
        let dst_id = self.get_or_create_ip_node(&flow.dst_ip).await?;

        let mut props = serde_json::Map::new();
        if let Some(sp) = flow.service_port {
            props.insert("service_port".to_string(), serde_json::json!(sp));
        }
        if let Some(ref sn) = flow.service_name {
            props.insert("service_name".to_string(), serde_json::json!(sn));
        }
        props.insert("flow_count".to_string(), serde_json::json!(flow.flow_count));
        props.insert("total_bytes".to_string(), serde_json::json!(flow.total_bytes));

        let request = CreateEdgeRequest {
            source: src_id,
            target: dst_id,
            edge_type: flow.protocol.clone(),
            properties_json: serde_json::Value::Object(props).to_string(),
            weight: 0.0,
            valid_from: Some(flow.first_seen as i64),
            valid_to: Some(flow.last_seen as i64),
        };

        let response = self.client.create_edge(request).await?.into_inner();
        if !response.success {
            return Err(format!("CreateEdge failed: {}", response.error).into());
        }

        Ok(())
    }

    /// Write a batch of flows to AstraeaDB.
    pub async fn write_batch(&mut self, flows: &[Flow]) -> Result<(), Box<dyn std::error::Error>> {
        for flow in flows {
            self.create_flow_edge(flow).await?;
        }
        Ok(())
    }

    /// Number of cached IP nodes.
    pub fn cached_node_count(&self) -> usize {
        self.ip_cache.len()
    }
}

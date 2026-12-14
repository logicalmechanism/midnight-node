// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 LogicalMechanism. Fork-only addition to midnight-node.
// Licensed under the Apache License, Version 2.0 (the "License");
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Trusted-relay mode (`trust_finality = true`): a non-validating node that follows the chain
//! without a Cardano db-sync connection.
//!
//! A stock node rebuilds every imported block's Cardano-derived inherents from db-sync and
//! rejects the block if they differ. In this mode the import queue still checks each block's
//! seal (the slot author's signature), but skips that comparison, so the node trusts what the
//! validators put in blocks and relies on GRANDPA finality, as a light client does. Block
//! execution and ledger state are unchanged: they never read Cardano data.
//!
//! The data sources below replace the db-sync ones:
//! - the four used only to build or check inherents are the existing mocks. Nothing calls them,
//!   because verification skips inherents and authoring is refused;
//! - committee-selection queries (`sidechain_getRegistrations`, `sidechain_getAriadneParameters`)
//!   return an error, since they need Cardano data this mode does not have;
//! - `sidechain_getStatus` reads the Cardano tip from Koios when `koios_url` is set.

use crate::cfg::midnight_cfg::MidnightCfg;
use crate::main_chain_follower::DataSources;
use async_trait::async_trait;
use authority_selection_inherents::{AriadneParameters, AuthoritySelectionDataSource};
use midnight_primitives::BridgeRecipient;
use midnight_primitives_mainchain_follower::{
	CNightObservationDataSourceMock, FederatedAuthorityObservationDataSourceMock,
};
use pallet_sidechain_rpc::SidechainRpcDataSource;
use partner_chains_mock_data_sources::{
	BlockDataSourceMock, McHashDataSourceMock, TokenBridgeDataSourceMock,
};
use serde::Deserialize;
use sidechain_domain::{
	CandidateRegistrations, EpochNonce, MainchainAddress, MainchainBlock, McBlockHash,
	McBlockNumber, McEpochNumber, McSlotNumber, PolicyId,
};
use std::{error::Error, sync::Arc, time::Duration};

type BoxError = Box<dyn Error + Send + Sync>;

const UNAVAILABLE: &str =
	"not available in trusted-relay mode: this node has no Cardano data source";

/// Logs a warning at start-up so a trusted-relay node is never mistaken for a stock one.
pub fn log_banner(cfg: &MidnightCfg) {
	log::warn!("⚠️  TRUSTED-RELAY MODE (trust_finality = true)");
	log::warn!("⚠️  Blocks are NOT checked against Cardano; this node trusts GRANDPA finality.");
	log::warn!("⚠️  Read finalized data only. This node cannot be a validator.");
	match &cfg.koios_url {
		Some(url) => {
			log::info!("Trusted relay: sidechain_getStatus reads the Cardano tip from {url}")
		},
		None => {
			log::info!("Trusted relay: no koios_url set; sidechain_getStatus will return an error")
		},
	}
}

/// Data sources for trusted-relay mode. Opens no database connection.
pub fn create_trusted_data_sources(cfg: &MidnightCfg) -> Result<DataSources, BoxError> {
	let block = Arc::new(BlockDataSourceMock::new(cfg.mc_epoch_duration_millis as u32));
	let sidechain_rpc: Arc<dyn SidechainRpcDataSource + Send + Sync> = match &cfg.koios_url {
		Some(url) => Arc::new(KoiosSidechainRpc::new(url)?),
		None => Arc::new(Unavailable),
	};
	Ok(DataSources {
		mc_hash: Arc::new(McHashDataSourceMock::new(block)),
		authority_selection: Arc::new(Unavailable),
		cnight_observation: Arc::new(CNightObservationDataSourceMock::new()),
		sidechain_rpc,
		federated_authority_observation: Arc::new(
			FederatedAuthorityObservationDataSourceMock::new(),
		),
		bridge: Arc::new(TokenBridgeDataSourceMock::<BridgeRecipient>::new()),
	})
}

/// Answers every query with an error: used where trusted-relay mode has no data.
struct Unavailable;

#[async_trait]
impl AuthoritySelectionDataSource for Unavailable {
	async fn get_ariadne_parameters(
		&self,
		_epoch_number: McEpochNumber,
		_d_parameter: PolicyId,
		_permissioned_candidates: PolicyId,
	) -> Result<AriadneParameters, BoxError> {
		Err(UNAVAILABLE.into())
	}

	async fn get_candidates(
		&self,
		_epoch: McEpochNumber,
		_committee_candidate_address: MainchainAddress,
	) -> Result<Vec<CandidateRegistrations>, BoxError> {
		Err(UNAVAILABLE.into())
	}

	async fn get_epoch_nonce(&self, _epoch: McEpochNumber) -> Result<Option<EpochNonce>, BoxError> {
		Err(UNAVAILABLE.into())
	}

	async fn data_epoch(&self, _for_epoch: McEpochNumber) -> Result<McEpochNumber, BoxError> {
		Err(UNAVAILABLE.into())
	}
}

#[async_trait]
impl SidechainRpcDataSource for Unavailable {
	async fn get_latest_block_info(&self) -> Result<MainchainBlock, BoxError> {
		Err(UNAVAILABLE.into())
	}
}

/// Reads the latest Cardano block from Koios (`GET {koios_url}/tip`).
struct KoiosSidechainRpc {
	tip_url: String,
	client: reqwest::Client,
}

impl KoiosSidechainRpc {
	fn new(base_url: &str) -> Result<Self, BoxError> {
		let client = reqwest::Client::builder().timeout(Duration::from_secs(10)).build()?;
		Ok(Self { tip_url: format!("{}/tip", base_url.trim_end_matches('/')), client })
	}
}

/// One row of Koios `/tip`. Koios returns more fields; these are the ones used.
#[derive(Deserialize)]
struct KoiosTip {
	hash: String,
	epoch_no: u32,
	abs_slot: u64,
	block_no: u32,
	/// Seconds since the UNIX epoch, the same unit as `MainchainBlock::timestamp`.
	block_time: u64,
}

impl TryFrom<KoiosTip> for MainchainBlock {
	type Error = BoxError;

	fn try_from(tip: KoiosTip) -> Result<Self, BoxError> {
		let hash: [u8; 32] = hex::decode(&tip.hash)?
			.try_into()
			.map_err(|_| "Koios block hash is not 32 bytes")?;
		Ok(MainchainBlock {
			number: McBlockNumber(tip.block_no),
			hash: McBlockHash(hash),
			epoch: McEpochNumber(tip.epoch_no),
			slot: McSlotNumber(tip.abs_slot),
			timestamp: tip.block_time,
		})
	}
}

#[async_trait]
impl SidechainRpcDataSource for KoiosSidechainRpc {
	async fn get_latest_block_info(&self) -> Result<MainchainBlock, BoxError> {
		let tips: Vec<KoiosTip> =
			self.client.get(&self.tip_url).send().await?.error_for_status()?.json().await?;
		tips.into_iter().next().ok_or("Koios /tip returned no rows")?.try_into()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	// A real Koios preprod `/tip` response, taken 2026-12-14.
	const TIP: &str = r#"[{"hash":"2c08beb336d7587f1d51b649d1a6fb6bdd1c6e216c1975ab5a3411f2fcd0d25f","epoch_no":331,"era":"Conway","abs_slot":141599295,"epoch_slot":248895,"block_height":5529612,"block_no":5529612,"block_time":1797282495}]"#;

	#[test]
	fn koios_tip_maps_to_mainchain_block() {
		let tips: Vec<KoiosTip> = serde_json::from_str(TIP).unwrap();
		let block: MainchainBlock = tips.into_iter().next().unwrap().try_into().unwrap();
		assert_eq!(block.number, McBlockNumber(5_529_612));
		assert_eq!(block.epoch, McEpochNumber(331));
		assert_eq!(block.slot, McSlotNumber(141_599_295));
		assert_eq!(block.timestamp, 1_797_282_495);
		assert_eq!(
			hex::encode(block.hash.0),
			"2c08beb336d7587f1d51b649d1a6fb6bdd1c6e216c1975ab5a3411f2fcd0d25f"
		);
	}

	#[test]
	fn koios_tip_rejects_short_hash() {
		let tip =
			KoiosTip { hash: "abcd".into(), epoch_no: 1, abs_slot: 1, block_no: 1, block_time: 1 };
		assert!(MainchainBlock::try_from(tip).is_err());
	}
}

use crate::common::*;
use crate::database;
use hbb_common::{
    bytes::Bytes,
    log,
    rendezvous_proto::*,
    tokio::sync::{Mutex, RwLock},
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use std::{collections::HashMap, collections::HashSet, net::SocketAddr, sync::Arc, time::Instant};

type IpBlockMap = HashMap<String, ((u32, Instant), (HashSet<String>, Instant))>;
type UserStatusMap = HashMap<Vec<u8>, Arc<(Option<Vec<u8>>, bool)>>;
type IpChangesMap = HashMap<String, (Instant, HashMap<String, i32>)>;
lazy_static::lazy_static! {
    pub(crate) static ref IP_BLOCKER: Mutex<IpBlockMap> = Default::default();
    pub(crate) static ref USER_STATUS: RwLock<UserStatusMap> = Default::default();
    pub(crate) static ref IP_CHANGES: Mutex<IpChangesMap> = Default::default();
}
pub const IP_CHANGE_DUR: u64 = 180;
pub const IP_CHANGE_DUR_X2: u64 = IP_CHANGE_DUR * 2;
pub const DAY_SECONDS: u64 = 3600 * 24;
pub const IP_BLOCK_DUR: u64 = 60;
// Same bound as the Pro server: a longer id is not a normal RustDesk id or hostname,
// and every peer entry and punch-request record keeps its own copy.
pub const MAX_PEER_ID_LEN: usize = 253;

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub(crate) struct PeerInfo {
    #[serde(default)]
    pub(crate) ip: String,
}

pub(crate) struct Peer {
    pub(crate) socket_addr: SocketAddr,
    pub(crate) last_reg_time: Instant,
    pub(crate) guid: Vec<u8>,
    pub(crate) uuid: Bytes,
    pub(crate) pk: Bytes,
    // pub(crate) user: Option<Vec<u8>>,
    pub(crate) info: PeerInfo,
    // pub(crate) disabled: bool,
    pub(crate) reg_pk: (u32, Instant), // how often register_pk
}

impl Default for Peer {
    fn default() -> Self {
        Self {
            socket_addr: "0.0.0.0:0".parse().unwrap(),
            last_reg_time: get_expired_time(),
            guid: Vec::new(),
            uuid: Bytes::new(),
            pk: Bytes::new(),
            info: Default::default(),
            // user: None,
            // disabled: false,
            reg_pk: (0, get_expired_time()),
        }
    }
}

pub(crate) type LockPeer = Arc<RwLock<Peer>>;

#[derive(Clone)]
pub(crate) struct PeerMap {
    map: Arc<RwLock<HashMap<String, LockPeer>>>,
    pub(crate) db: database::Database,
}

impl PeerMap {
    pub(crate) async fn new() -> ResultType<Self> {
        let db = get_arg_opt("DB_URL").unwrap_or_else(|| {
            let mut db = "db_v2.sqlite3".to_owned();
            #[cfg(all(windows, not(debug_assertions)))]
            {
                if let Some(path) = hbb_common::config::Config::icon_path().parent() {
                    db = format!("{}\\{}", path.to_str().unwrap_or("."), db);
                }
            }
            #[cfg(not(windows))]
            {
                db = format!("./{db}");
            }
            db
        });
        log::info!("DB_URL={}", db);
        let pm = Self {
            map: Default::default(),
            db: database::Database::new(&db).await?,
        };
        Ok(pm)
    }

    #[inline]
    pub(crate) async fn update_pk(
        &mut self,
        id: String,
        peer: LockPeer,
        addr: SocketAddr,
        uuid: Bytes,
        pk: Bytes,
        ip: String,
    ) -> register_pk_response::Result {
        log::info!("update_pk {} {:?} {:?} {:?}", id, addr, uuid, pk);
        let (info_str, guid) = {
            let mut w = peer.write().await;
            w.socket_addr = addr;
            w.uuid = uuid.clone();
            w.pk = pk.clone();
            w.last_reg_time = Instant::now();
            w.info.ip = ip;
            (
                serde_json::to_string(&w.info).unwrap_or_default(),
                w.guid.clone(),
            )
        };
        if guid.is_empty() {
            match self.db.insert_peer(&id, &uuid, &pk, &info_str).await {
                Err(err) => {
                    log::error!("db.insert_peer failed: {}", err);
                    return register_pk_response::Result::SERVER_ERROR;
                }
                Ok(guid) => {
                    peer.write().await.guid = guid;
                }
            }
        } else {
            if let Err(err) = self.db.update_pk(&guid, &id, &pk, &info_str).await {
                log::error!("db.update_pk failed: {}", err);
                return register_pk_response::Result::SERVER_ERROR;
            }
            log::info!("pk updated instead of insert");
        }
        register_pk_response::Result::OK
    }

    #[inline]
    pub(crate) async fn get(&self, id: &str) -> Option<LockPeer> {
        let p = self.map.read().await.get(id).cloned();
        if p.is_some() {
            return p;
        } else if let Ok(Some(v)) = self.db.get_peer(id).await {
            let peer = Peer {
                guid: v.guid,
                uuid: v.uuid.into(),
                pk: v.pk.into(),
                // user: v.user,
                info: serde_json::from_str::<PeerInfo>(&v.info).unwrap_or_default(),
                // disabled: v.status == Some(0),
                ..Default::default()
            };
            let peer = Arc::new(RwLock::new(peer));
            self.map.write().await.insert(id.to_owned(), peer.clone());
            return Some(peer);
        }
        None
    }

    #[inline]
    pub(crate) async fn get_or(&self, id: &str) -> LockPeer {
        if let Some(p) = self.get(id).await {
            return p;
        }
        let mut w = self.map.write().await;
        if let Some(p) = w.get(id) {
            return p.clone();
        }
        let tmp = LockPeer::default();
        w.insert(id.to_owned(), tmp.clone());
        tmp
    }

    #[inline]
    pub(crate) async fn get_in_memory(&self, id: &str) -> Option<LockPeer> {
        self.map.read().await.get(id).cloned()
    }

    #[inline]
    pub(crate) async fn is_in_memory(&self, id: &str) -> bool {
        self.map.read().await.contains_key(id)
    }

    pub(crate) async fn change_id(
        &self,
        old_id: &str,
        new_id: &str,
        uuid: &[u8],
    ) -> Result<register_pk_response::Result, register_pk_response::Result> {
        let Some(old_peer) = self.get(old_id).await else {
            return Err(register_pk_response::Result::UUID_MISMATCH);
        };
        let (guid, pk, info_str) = {
            let r = old_peer.read().await;
            if r.uuid.as_ref() != uuid || r.uuid.is_empty() {
                return Err(register_pk_response::Result::UUID_MISMATCH);
            }
            (
                r.guid.clone(),
                r.pk.clone(),
                serde_json::to_string(&r.info).unwrap_or_default(),
            )
        };
        if old_id == new_id {
            return Ok(register_pk_response::Result::OK);
        }
        if let Some(existing) = self.get(new_id).await {
            if !existing.read().await.uuid.is_empty() {
                return Err(register_pk_response::Result::ID_EXISTS);
            }
        }
        if !guid.is_empty() {
            if let Err(err) = self.db.update_pk(&guid, new_id, &pk, &info_str).await {
                log::error!("db.update_pk (change_id {} -> {}) failed: {}", old_id, new_id, err);
                return Err(register_pk_response::Result::SERVER_ERROR);
            }
        }
        let mut map = self.map.write().await;
        if let Some(existing) = map.get(new_id) {
            if !existing.read().await.uuid.is_empty() {
                return Err(register_pk_response::Result::ID_EXISTS);
            }
        }
        map.remove(old_id);
        map.insert(new_id.to_owned(), old_peer);
        log::info!("change_id {} -> {} ok", old_id, new_id);
        Ok(register_pk_response::Result::OK)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;

    #[tokio::test]
    async fn change_id_migrates_peer_and_enforces_uuid_and_uniqueness() {
        let pm = PeerMap {
            map: Default::default(),
            db: database::Database::new("sqlite::memory:").await.unwrap(),
        };
        let peer_a = pm.get_or("old_peer_1").await;
        let mut pm_mut = pm.clone();
        let res = pm_mut
            .update_pk(
                "old_peer_1".to_owned(),
                peer_a,
                "127.0.0.1:12345".parse().unwrap(),
                Bytes::from_static(b"uuid-aaa"),
                Bytes::from_static(b"pk-aaa"),
                "127.0.0.1".to_owned(),
            )
            .await;
        assert_eq!(res, register_pk_response::Result::OK);

        let peer_b = pm.get_or("taken_id_2").await;
        pm_mut
            .update_pk(
                "taken_id_2".to_owned(),
                peer_b,
                "127.0.0.1:12346".parse().unwrap(),
                Bytes::from_static(b"uuid-bbb"),
                Bytes::from_static(b"pk-bbb"),
                "127.0.0.1".to_owned(),
            )
            .await;

        assert_eq!(
            pm.change_id("old_peer_1", "new_peer_1", b"wrong-uuid").await,
            Err(register_pk_response::Result::UUID_MISMATCH)
        );
        assert_eq!(
            pm.change_id("old_peer_1", "taken_id_2", b"uuid-aaa").await,
            Err(register_pk_response::Result::ID_EXISTS)
        );
        assert_eq!(
            pm.change_id("old_peer_1", "new_peer_1", b"uuid-aaa").await,
            Ok(register_pk_response::Result::OK)
        );
        assert!(pm.get("old_peer_1").await.is_none());
        let migrated = pm.get("new_peer_1").await.expect("migrated peer");
        assert_eq!(migrated.read().await.uuid.as_ref(), b"uuid-aaa");
        assert_eq!(migrated.read().await.pk.as_ref(), b"pk-aaa");
    }
}

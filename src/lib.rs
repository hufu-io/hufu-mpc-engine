//! Thin threshold adapter around CGGMP24. No dealer, reconstruction, or raw-digest API.
//! The caller is a private local worker, never a DApp or relay endpoint.
use cggmp24::{suite::{Secp256k1, SecurityLevel128}, DataToSign, ExecutionId};
use rand_core::OsRng;
use round_based::{MessageDestination, state_machine::{StateMachine, ProceedResult, wrap_protocol}, Incoming, MessageType};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::Digest;
use wasm_bindgen::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use cggmp24::key_share::AnyKeyShare;

trait Machine {
    fn step(&mut self, incoming: Option<Value>) -> Result<Value, String>;
}
struct TypedMachine<S> { state: S, parties: u16 }
impl<S, M> Machine for TypedMachine<S>
where S: StateMachine<Output=Result<Value,String>, Msg=M>, M: Serialize + DeserializeOwned {
    fn step(&mut self, incoming: Option<Value>) -> Result<Value,String> {
        if let Some(v) = incoming {
            let sender = v["sender"].as_u64().ok_or("missing sender")?;
            if sender >= u64::from(self.parties) { return Err("invalid sender".into()); }
            self.state.received_msg(Incoming {
                id: v["id"].as_u64().ok_or("missing id")?, sender: sender as u16,
                msg_type: match v["type"].as_str() { Some("broadcast")=>MessageType::Broadcast,Some("p2p")=>MessageType::P2P,_=>return Err("invalid message type".into()) },
                msg: serde_json::from_value(v["body"].clone()).map_err(|_| "invalid protocol message")?,
            }).map_err(|_| "unexpected protocol message")?;
        }
        match self.state.proceed() {
            ProceedResult::SendMsg(m) => Ok(json!({"status":"send","recipient":match m.recipient {MessageDestination::AllParties=>None,MessageDestination::OneParty(i)=>Some(i)},"type":if m.recipient.is_broadcast(){"broadcast"}else{"p2p"},"body":serde_json::to_value(m.msg).map_err(|_| "cannot encode protocol message")?})),
            ProceedResult::NeedsOneMoreMessage => Ok(json!({"status":"wait"})),
            ProceedResult::Yielded => Ok(json!({"status":"yield"})),
            ProceedResult::Output(out) => out.map(|value|json!({"status":"complete","value":value})),
            ProceedResult::Error(_) => Err("protocol state failed".into()),
        }
    }
}

#[wasm_bindgen]
pub struct MpcEngine { next: u32, sessions: BTreeMap<u32, Box<dyn Machine>>, used: BTreeSet<String> }
#[wasm_bindgen]
impl MpcEngine {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self { Self {next:1,sessions:BTreeMap::new(),used:BTreeSet::new()} }
    /// Each execution ID must be fresh, authenticated and shared out of band by both parties.
    pub fn begin(&mut self, stage: &str, index: u16, execution_hex: &str, local_input: &str) -> Result<u32,JsValue> {
        if index>=16 || self.sessions.len()>=4 { return Err(JsValue::from_str("invalid party or too many sessions")); }
        let eid=hex::decode(execution_hex).map_err(|_| JsValue::from_str("invalid execution id"))?;
        if eid.len()!=32 { return Err(JsValue::from_str("execution id must be 32 bytes")); }
        if !self.used.insert(format!("{stage}:{execution_hex}")) || self.used.len()>4096 {return Err(JsValue::from_str("execution already consumed"));}
        let input:Value=serde_json::from_str(local_input).map_err(|_|JsValue::from_str("invalid local input"))?;
        let (n,t)=if let Some(policy)=input.get("policy") {
            if policy.as_object().map(|m|m.len())!=Some(3)||policy["version"]!=2 {return Err(JsValue::from_str("invalid threshold policy"));}
            let n=policy["participants"].as_u64().ok_or_else(||JsValue::from_str("invalid participant count"))?;
            let t=policy["threshold"].as_u64().ok_or_else(||JsValue::from_str("invalid threshold"))?;
            (n,t)
        }else{(2,2)};
        if n<2 || n>16 || t<2 || t>n {return Err(JsValue::from_str("unsupported threshold policy"));}
        let n=n as u16;let t=t as u16;
        if stage!="sign"&&index>=n {return Err(JsValue::from_str("participant index out of bounds"));}
        let is_threshold=input.get("policy").is_some();
        let machine:Box<dyn Machine> = match stage {
            "keygen" => if is_threshold {
                Box::new(TypedMachine {state:wrap_protocol(move |party| async move {
                    let mut rng=OsRng;
                    let share=cggmp24::keygen::<Secp256k1>(ExecutionId::new(&eid),index,n)
                        .set_threshold(t).start(&mut rng,party).await.map_err(|_|"key generation failed")?;
                    serde_json::to_value(share).map_err(|_|"cannot encode local share".into())
                }), parties:n })
            } else {
                Box::new(TypedMachine {state:wrap_protocol(move |party| async move {
                    let mut rng=OsRng;
                    let share=cggmp24::keygen::<Secp256k1>(ExecutionId::new(&eid),index,n)
                        .start(&mut rng,party).await.map_err(|_|"key generation failed")?;
                    serde_json::to_value(share).map_err(|_|"cannot encode local share".into())
                }), parties:n })
            },
            "aux" => Box::new(TypedMachine { state:wrap_protocol(move |party| async move {
                let mut rng=OsRng;
                let primes=cggmp24::PregeneratedPrimes::<SecurityLevel128>::generate(&mut rng);
                let aux=cggmp24::aux_info_gen::<SecurityLevel128>(ExecutionId::new(&eid),index,n,primes)
                    .start(&mut rng,party).await.map_err(|_|"auxiliary generation failed")?;
                serde_json::to_value(aux).map_err(|_|"cannot encode local auxiliary state".into())
            }), parties:n }),
            "sign" => {
                let share:cggmp24::KeyShare<Secp256k1>=serde_json::from_value(input["share"].clone()).map_err(|_|JsValue::from_str("invalid local share"))?;
                let signers:Vec<u16>=match input.get("signers") {Some(v)=>serde_json::from_value(v.clone()).map_err(|_|JsValue::from_str("invalid selected participants"))?,None=>vec![0,1]};
                if share.n()!=n || share.min_signers()!=t || signers.len()!=usize::from(t) || usize::from(index)>=signers.len() || share.i!=signers[usize::from(index)] || signers.iter().any(|i|*i>=n) || signers.windows(2).any(|w|w[0]>=w[1]) {return Err(JsValue::from_str("local participant or threshold mismatch"));}
                let message=hex::decode(input["preimage"].as_str().ok_or_else(||JsValue::from_str("original preimage required"))?).map_err(|_|JsValue::from_str("invalid preimage"))?;
                if message.is_empty() || message.len()>1048576 {return Err(JsValue::from_str("invalid preimage size"));}
                let hash_bytes = match input["hash"].as_str(){Some("sha256")=>sha2::Sha256::digest(&message).to_vec(),Some("keccak256")=>sha3::Keccak256::digest(&message).to_vec(),_=>return Err(JsValue::from_str("unsupported hash mode"))};
                let data:DataToSign<Secp256k1>=match input["hash"].as_str(){
                    Some("sha256")=>DataToSign::digest(&message),
                    Some("keccak256")=>DataToSign::from_different_digest(sha3::Keccak256::new().chain_update(&message)),
                    _=>return Err(JsValue::from_str("unsupported hash mode")),
                };
                Box::new(TypedMachine { state:wrap_protocol(move |party| async move {
                    let mut rng=OsRng;
                    let signature=cggmp24::signing(ExecutionId::new(&eid),index,&signers,&share)
                        .sign(&mut rng,party,&data).await.map_err(|_|"threshold signing failed")?;
                    let mut bytes=vec![0;64];signature.write_to_slice(&mut bytes);
                    let public=share.shared_public_key().to_bytes(true);
                    let expected=k256::ecdsa::VerifyingKey::from_sec1_bytes(public.as_bytes()).map_err(|_|"invalid aggregate public key".to_string())?;
                    let sig=k256::ecdsa::Signature::from_slice(&bytes).map_err(|_|"invalid aggregate signature".to_string())?;
                    let recovery=(0..4u8).find(|v| k256::ecdsa::VerifyingKey::recover_from_prehash(&hash_bytes,&sig,k256::ecdsa::RecoveryId::from_byte(*v).unwrap()).is_ok_and(|k|k==expected)).ok_or("signature recovery failed")?;
                    Ok(json!({"signature":hex::encode(bytes),"recovery":recovery,"publicKey":hex::encode(public),"digest":hex::encode(hash_bytes)}))
                }), parties:t })
            },
            _=>return Err(JsValue::from_str("unsupported stage")),
        };
        let id=self.next;self.next=self.next.checked_add(1).ok_or_else(||JsValue::from_str("handle exhausted"))?;
        self.sessions.insert(id,machine);Ok(id)
    }
    /// Assemble only THIS participant's two local outputs. No other party share accepted.
    pub fn complete_local_share(&self, keygen_json:&str, aux_json:&str) -> Result<String,JsValue> {
        let core:cggmp24::IncompleteKeyShare<<Secp256k1 as cggmp24::suite::KeygenSuite>::Curve>=serde_json::from_str(keygen_json).map_err(|_|JsValue::from_str("invalid local core share"))?;
        let aux:cggmp24::key_share::AuxInfo<SecurityLevel128>=serde_json::from_str(aux_json).map_err(|_|JsValue::from_str("invalid local aux data"))?;
        let share=cggmp24::KeyShare::<Secp256k1>::from_parts((core,aux)).map_err(|_|JsValue::from_str("local key share validation failed"))?;
        serde_json::to_string(&share).map_err(|_|JsValue::from_str("local serialization failed"))
    }
    pub fn step(&mut self, handle:u32, incoming:&str) -> Result<String,JsValue> {
        let message=if incoming.is_empty(){None}else{Some(serde_json::from_str(incoming).map_err(|_|JsValue::from_str("invalid incoming envelope"))?)};
        let state=self.sessions.get_mut(&handle).ok_or_else(||JsValue::from_str("unknown or interrupted session"))?;
        let result=state.step(message);
        if result.as_ref().is_err() || result.as_ref().is_ok_and(|v|v["status"]=="complete") {self.sessions.remove(&handle);}
        serde_json::to_string(&result.map_err(|_|JsValue::from_str("MPC protocol aborted"))?).map_err(|_|JsValue::from_str("cannot encode result"))
    }
    pub fn local_key_info(&self, local_share:&str) -> Result<String,JsValue> {
        let share:cggmp24::KeyShare<Secp256k1>=serde_json::from_str(local_share).map_err(|_|JsValue::from_str("invalid local share"))?;
        if share.n()<2 || share.n()>16 || share.min_signers()<2 || share.min_signers()>share.n() {return Err(JsValue::from_str("unsupported threshold keyset"));}
        Ok(json!({"party":share.i,"participants":share.n(),"threshold":share.min_signers(),"publicKey":hex::encode(share.shared_public_key().to_bytes(true))}).to_string())
    }
    pub fn capabilities(&self)->String {json!({"adapterVersion":2,"library":"cggmp24","libraryVersion":"0.7.0","minThreshold":2,"maxParticipants":16,"genericThreshold":true}).to_string()}
    pub fn abort(&mut self, handle:u32) {self.sessions.remove(&handle);}
    pub fn close(&mut self) {self.sessions.clear();}
}

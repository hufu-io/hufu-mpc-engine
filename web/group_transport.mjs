// General m/N routing over authenticated pairwise channels. The cryptographic
// implementation remains WebCrypto ECDH/HKDF/AES-GCM in transport.mjs.
import {PrivateTransport,pairingFingerprint,canonical} from './transport.mjs';
const enc=new TextEncoder();
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
export async function groupFingerprint(config){
  const {policy,members}=config;
  if(Object.keys(config).sort().join(',')!=='chain,epoch,id,members,policy,version'||config.version!==2||config.epoch!==1||!/^([a-f0-9]{64})$/.test(config.id)||!['18b4d5837d83a8f7203ea57cb7ab37b9cef59547ea307e70b1bf1103cb06043f','eip155:11155111'].includes(config.chain))throw Error('Invalid group configuration');
  if(!policy||Object.keys(policy).sort().join(',')!=='participants,threshold,version'||policy.version!==2||!Number.isSafeInteger(policy.threshold)||!Number.isSafeInteger(policy.participants)||policy.threshold<2||policy.threshold>policy.participants||policy.participants>16||!Array.isArray(members)||members.length!==policy.participants)throw Error('Invalid threshold policy');
  const keys=new Set();for(let i=0;i<members.length;i++){const m=members[i];if(!m||Object.keys(m).sort().join(',')!=='index,publicKey'||m.index!==i||!/^04[a-f0-9]{128}$/.test(m.publicKey)||keys.has(m.publicKey))throw Error('Invalid group member roster');keys.add(m.publicKey);}
  return hex(await crypto.subtle.digest('SHA-256',enc.encode(canonical({domain:'hufu-mpc-group-v2',config}))));
}
export class GroupTransport {
  static async open(config,party,own,confirmed){
    const fingerprint=await groupFingerprint(config);
    if(fingerprint!==confirmed||!Number.isSafeInteger(party)||party<0||party>=config.policy.participants||own.publicKey!==config.members[party].publicKey)throw Error('Group identity is not confirmed');
    const edges=new Map();
    for(const member of config.members){if(member.index===party)continue;const low=Math.min(party,member.index),high=Math.max(party,member.index);
      const id=hex(await crypto.subtle.digest('SHA-256',enc.encode(`hufu-mpc-edge-v2:${fingerprint}:${low}:${high}`)));
      const first=config.members[low].publicKey,second=config.members[high].publicKey;
      const edgeFingerprint=await pairingFingerprint(id,first,second);
      edges.set(member.index,await PrivateTransport.open(id,party===low?0:1,own,member.publicKey,edgeFingerprint));
    }
    return new GroupTransport(config,party,edges,fingerprint);
  }
  constructor(config,party,edges,fingerprint){this.config=config;this.party=party;this.edges=edges;this.fingerprint=fingerprint;}
  async seal(to,session,seq,value){const edge=this.edges.get(to);if(!edge)throw Error('Invalid group recipient');return {version:2,group:this.config.id,session,sender:this.party,recipient:to,seq,packet:await edge.seal(session,seq,value)};}
  async unseal(session,seq,frame){if(Object.keys(frame).sort().join(',')!=='group,packet,recipient,sender,seq,session,version'||frame.version!==2||frame.group!==this.config.id||frame.session!==session||frame.recipient!==this.party||frame.seq!==seq)throw Error('Invalid group packet');const edge=this.edges.get(frame.sender);if(!edge)throw Error('Invalid group sender');return edge.unseal(session,seq,frame.packet);}
  close(){for(const edge of this.edges.values())edge.close();this.edges.clear();}
}

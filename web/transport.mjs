// Private local-device transport. The relay sees only authenticated ciphertext.
const enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true});
export function canonical(v){if(Array.isArray(v))return '['+v.map(canonical).join(',')+']';if(v!==null&&typeof v==='object')return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}';if(typeof v==='number'&&!Number.isSafeInteger(v))throw Error('Invalid numeric field');return JSON.stringify(v);}
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const unhex=s=>{if(typeof s!=='string'||s.length%2||!/^[a-f0-9]+$/.test(s))throw Error('Invalid encoding');return Uint8Array.from(s.match(/../g),x=>parseInt(x,16));};
const id=s=>{if(typeof s!=='string'||!/^[a-f0-9]{64}$/.test(s))throw Error('Invalid identifier');return s;};
export async function newTransportKey(){const pair=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);return {privateKey:await crypto.subtle.exportKey('jwk',pair.privateKey),publicKey:hex(await crypto.subtle.exportKey('raw',pair.publicKey))};}
export async function pairingFingerprint(pair,appPublic,chromePublic){id(pair);return hex(await crypto.subtle.digest('SHA-256',enc.encode(canonical({domain:'hufu-mpc-pair-v1',pair,appPublic,chromePublic}))));}
export class PrivateTransport {
  constructor(pair,party,keys){this.pair=pair;this.party=party;this.keys=keys;}
  static async open(pair,party,own,peer,confirmedFingerprint){
    id(pair);if(party!==0&&party!==1)throw Error('Invalid participant');
    const local=await crypto.subtle.importKey('jwk',own.privateKey,{name:'ECDH',namedCurve:'P-256'},false,['deriveBits']);
    const remote=await crypto.subtle.importKey('raw',unhex(peer),{name:'ECDH',namedCurve:'P-256'},false,[]);
    const rawPublic=await crypto.subtle.importKey('jwk',{kty:'EC',crv:'P-256',x:own.privateKey.x,y:own.privateKey.y,ext:true},{name:'ECDH',namedCurve:'P-256'},true,[]);
    if(hex(await crypto.subtle.exportKey('raw',rawPublic))!==own.publicKey||own.publicKey===peer)throw Error('Invalid paired identity');
    const fingerprint=await pairingFingerprint(pair,party===0?own.publicKey:peer,party===1?own.publicKey:peer);
    if(confirmedFingerprint!==fingerprint)throw Error('Confirm pairing fingerprint on both devices first');
    const secret=await crypto.subtle.deriveBits({name:'ECDH',public:remote},local,256);
    const material=await crypto.subtle.importKey('raw',secret,'HKDF',false,['deriveKey']);new Uint8Array(secret).fill(0);
    const keys=await Promise.all([0,1].map(sender=>crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:unhex(pair),info:enc.encode(`hufu-mpc-e2e-v1:${fingerprint}:${sender}`)},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])));
    return new PrivateTransport(pair,party,keys);
  }
  header(session,party,seq){id(session);if((party!==0&&party!==1)||!Number.isSafeInteger(seq)||seq<1||seq>100000)throw Error('Invalid sequence');return {version:1,pair:this.pair,session,party,seq};}
  async seal(session,seq,value){const header=this.header(session,this.party,seq),nonce=crypto.getRandomValues(new Uint8Array(12)),plain=enc.encode(canonical(value));if(plain.length>1048576)throw Error('Packet too large');const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:enc.encode(canonical(header)),tagLength:128},this.keys[this.party],plain);return {...header,nonce:hex(nonce),ciphertext:hex(ciphertext)};}
  async unseal(session,seq,packet){const header=this.header(session,1-this.party,seq);if(Object.keys(packet).sort().join(',')!=='ciphertext,nonce,pair,party,seq,session,version'||canonical(header)!==canonical(Object.fromEntries(Object.keys(header).map(k=>[k,packet[k]])))||typeof packet.ciphertext!=='string'||packet.ciphertext.length>2097184||typeof packet.nonce!=='string'||packet.nonce.length!==24)throw Error('Unexpected encrypted packet');const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:unhex(packet.nonce),additionalData:enc.encode(canonical(header)),tagLength:128},this.keys[1-this.party],unhex(packet.ciphertext));return JSON.parse(dec.decode(plain));}
  close(){this.keys=[];}
}

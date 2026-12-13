import { Stream, Hello, BepFrame, helloFrame, frame, closeBody, hex, deviceID, clusterBody, verifyCluster } from '@harmonysync/core';
import { common } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { socket } from '@kit.NetworkKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { cert } from '@kit.DeviceCertificateKit';
import { runCodecTests } from './BepTests';

@Component
export struct PeerProbe {
  @State status:string='H008.5: ready';
  @State busy:boolean=false;
  private async raw(name:string):Promise<Uint8Array>{
    const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
    return await ctx.resourceManager.getRawFileContent('h008-test/'+name);
  }
  private async pem(name:string):Promise<string>{
    const b=await this.raw(name);let s='';for(let i=0;i<b.length;i++){s+=String.fromCharCode(b[i]);}return s;
  }
  private async sha(b:Uint8Array):Promise<Uint8Array>{
    const md=cryptoFramework.createMd('SHA256');await md.update({data:b});const out=await md.digest();return out.data;
  }
  private async attempt(port:number, label:string, expect:string):Promise<boolean>{
    let tls:socket.TLSSocket|undefined=undefined;let stage='codec';
    try{
      const tests=runCodecTests();
      const local=await this.sha(await this.raw('client.der'));
      const remote=await this.sha(await this.raw('server.der'));
      if(deviceID(local)!=='3KCCYV2-2NFZ5IG-YEHMNTD-2WSIYPS-27N7G35-553POL4-CJJWCFE-JYCJYA6'||deviceID(remote)!=='2QQDYY2-OIFO3MN-LPVUQH6-QQORGV6-VUJSOKS-BDPM2XF-7EUXIBX-Y5BYJQL'){throw new Error('Device ID mismatch');}
      verifyCluster(await this.raw('real-cluster.bin'),local,remote);
      const body=clusterBody(local,remote);
      if(hex(body)!==hex(await this.raw('client-cluster.bin'))){throw new Error('cluster vector mismatch');}
      console.info('H0085_CODEC '+label+' PASS regression='+tests.toString()+' identity=2 cluster=2');
      stage='TLS';
      const opts:socket.TLSSecureOptions={ca:await this.pem('trusted.pem'),cert:await this.pem('client.pem'),key:await this.pem('client.key'),protocols:[socket.Protocol.TLSv13],isBidirectionalAuthentication:true};
      const sock:socket.TLSSocket=socket.constructTLSSocketInstance();tls=sock;
      await sock.bind({address:'0.0.0.0',port:0,family:1});
      const stream=new Stream();let failed='';
      sock.on('message',(m:socket.SocketMessageInfo)=>{try{const chunk=new Uint8Array(m.message);console.info('H0085_RX '+label+' n='+chunk.length.toString()+' prefix='+hex(chunk.slice(0,Math.min(chunk.length,16))));stream.push(chunk);}catch(e){const err=e as Error;failed=err.message;}});
      sock.on('error',(e:BusinessError)=>{failed=e.code.toString()+' '+e.message;});
      await sock.connect({address:{address:'10.0.2.2',port:port,family:1},secureOptions:opts,ALPNProtocols:['bep/1.0'],skipRemoteValidation:false,timeout:5000});
      const protocol:string=await sock.getProtocol();if(protocol!=='TLSv1.3'){throw new Error('TLS version');}
      const peer:cert.EncodingBlob=await sock.getRemoteCertificate();
      const x509=await cert.createX509Cert(peer);const encoded=await x509.getEncoded();
      const pinOK=hex(await this.sha(encoded.data))===hex(remote);
      stage='Hello';
      const h:Hello={deviceName:'Harmony H008 Lab',clientName:'harmony-sync-native',clientVersion:'0.0.1'};
      await sock.send(helloFrame(h).buffer);
      const deadline=Date.now()+10000;
      let hello:Hello|null=null;
      while(hello===null&&failed===''&&Date.now()<deadline){
        hello=stream.nextHello();if(hello===null){await new Promise<void>((resolve)=>{setTimeout(()=>{resolve();},10);});}
      }
      if(hello===null||failed!==''){throw new Error('Hello incomplete '+failed);}
      if(!pinOK){stage='pin';throw new Error('server certificate rejected');}
      if(hello.clientName.toLowerCase()!=='syncthing'){throw new Error('unexpected implementation');}
      stream.authorize();console.info('H0085_HELLO '+label+' PASS '+hello.clientName+' '+hello.clientVersion+' '+protocol);
      stage='ClusterConfig';
      await sock.send(frame(0,body).buffer);
      let received:BepFrame|null=null;
      while(received===null&&failed===''&&Date.now()<deadline){
        received=stream.nextFrame();if(received===null){await new Promise<void>((resolve)=>{setTimeout(()=>{resolve();},10);});}
      }
      if(received===null||failed!==''||received.messageType!==0){throw new Error('cluster incomplete '+failed);}
      stage='verify-cluster';
      verifyCluster(received.body,local,remote);
      console.info('H0085_CLUSTER '+label+' PASS folder=h008-lab devices=2 bytes='+received.body.length.toString());
      await sock.send(frame(7,closeBody('H008.5 '+label+' complete')).buffer);
      console.info('H0085_CASE '+label+' '+(expect==='pass'?'PASS':'FAIL unexpected acceptance'));
      return expect==='pass';
    }catch(e){const err=e as BusinessError;const ok=(expect==='pin'&&stage==='pin'&&err.message==='server certificate rejected')||(expect==='cluster'&&stage==='verify-cluster'&&err.message==='unexpected cluster configuration');
      console.info('H0085_CASE '+label+' '+(ok?'PASS rejected':'FAIL')+' stage='+stage+' '+err.message);return ok;}
    finally{if(tls!==undefined){try{await tls.close();}catch(e){}}}
  }
  private async run():Promise<void>{
    if(this.busy){return;}this.busy=true;let passed=0;
    try{
      for(let i=1;i<=5;i++){this.status='H008.5: real '+i.toString();if(await this.attempt(18788,'real-'+i.toString(),'pass')){passed++;}await new Promise<void>((resolve)=>{setTimeout(()=>{resolve();},250);});}
      if(await this.attempt(18789,'wrong-pin','pin')){passed++;}
      if(await this.attempt(18790,'wrong-folder','cluster')){passed++;}
      if(await this.attempt(18788,'recovery','pass')){passed++;}
      this.status='H008.5: '+passed.toString()+'/8';console.info('H0085_DONE '+passed.toString()+'/8');
    }finally{this.busy=false;}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run H008 native test').enabled(!this.busy).onClick(()=>{this.run();})
    }.padding(12)
  }
}

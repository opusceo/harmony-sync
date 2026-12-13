import { Stream, Hello, BepFrame, helloFrame, frame, closeBody, readClose, hex } from '@harmonysync/core';
import { common } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { socket } from '@kit.NetworkKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { cert } from '@kit.DeviceCertificateKit';
import { runCodecTests } from './BepTests';

@Component
export struct BepProbe {
  @State status:string='H007: ready';
  @State busy:boolean=false;
  private async raw(name:string):Promise<Uint8Array>{
    const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
    return await ctx.resourceManager.getRawFileContent('h006-test/'+name);
  }
  private async pem(name:string):Promise<string>{
    const b=await this.raw(name);let s='';for(let i=0;i<b.length;i++){s+=String.fromCharCode(b[i]);}return s;
  }
  private async sha(b:Uint8Array):Promise<string>{
    const md=cryptoFramework.createMd('SHA256');await md.update({data:b});const out=await md.digest();return hex(out.data);
  }
  private async run():Promise<void>{
    if(this.busy){return;}this.busy=true;
    let tls:socket.TLSSocket|undefined=undefined;let stage='codec';
    try{
      const tests=runCodecTests();console.info('H007_CODEC PASS count='+tests.toString());
      this.status='H007: '+tests.toString()+' codec tests OK; TLS';
      stage='TLS';
      const opts:socket.TLSSecureOptions={ca:await this.pem('trusted.pem'),cert:await this.pem('client.pem'),key:await this.pem('client.key'),protocols:[socket.Protocol.TLSv13],isBidirectionalAuthentication:true};
      const sock:socket.TLSSocket=socket.constructTLSSocketInstance();tls=sock;
      await sock.bind({address:'0.0.0.0',port:0,family:1});
      await sock.connect({address:{address:'10.0.2.2',port:18787,family:1},secureOptions:opts,skipRemoteValidation:false,timeout:5000});
      const stream=new Stream();let failed='';
      sock.on('message',(m:socket.SocketMessageInfo)=>{try{stream.push(new Uint8Array(m.message));}catch(e){const err=e as Error;failed=err.message;}});
      sock.on('error',(e:BusinessError)=>{failed=e.code.toString()+' '+e.message;});
      const protocol:string=await sock.getProtocol();if(protocol!=='TLSv1.3'){throw new Error('TLS 1.3 required');}
      const peer:cert.EncodingBlob=await sock.getRemoteCertificate();
      const x509=await cert.createX509Cert(peer);const encoded=await x509.getEncoded();
      const pinOK=await this.sha(encoded.data)===await this.sha(await this.raw('server.der'));
      stage='Hello';
      const h:Hello={deviceName:'Harmony Lab',clientName:'harmony-sync',clientVersion:'0.0.1'};
      await sock.send(helloFrame(h).buffer);
      const deadline=Date.now()+10000;
      let hello:Hello|null=null;
      while(hello===null&&failed===''&&Date.now()<deadline){
        hello=stream.nextHello();if(hello===null){await new Promise<void>((resolve)=>{setTimeout(()=>{resolve();},10);});}
      }
      if(hello===null||failed!==''){throw new Error('Hello incomplete '+failed);}
      if(!pinOK){throw new Error('server identity rejected after Hello');}
      if(hello.deviceName!=='Linux Lab'||hello.clientName!=='bep-reference'){throw new Error('unexpected fixture identity');}
      stream.authorize();console.info('H007_HELLO PASS protocol='+protocol);
      stage='ClusterConfig';
      await sock.send(frame(0,new Uint8Array(0)).buffer);
      let expected=0;let done=false;
      while(!done&&failed===''&&Date.now()<deadline){
        const f:BepFrame|null=stream.nextFrame();
        if(f===null){await new Promise<void>((resolve)=>{setTimeout(()=>{resolve();},10);});continue;}
        if(expected===0&&f.messageType===0&&f.body.length===0){console.info('H007_CLUSTER PASS');expected=6;}
        else if(expected===6&&f.messageType===6&&f.body.length===0){await sock.send(frame(6,new Uint8Array(0)).buffer);console.info('H007_PING PASS');expected=7;}
        else if(expected===7&&f.messageType===7&&readClose(f.body)==='test complete'){await sock.send(frame(7,closeBody('test complete')).buffer);console.info('H007_CLOSE PASS');done=true;}
        else{throw new Error('unexpected frame '+f.messageType.toString());}
      }
      if(!done||failed!==''){throw new Error('incomplete exchange '+failed);}
      stream.finish();this.status='H007: '+tests.toString()+' tests + TLS BEP PASS';
      console.info('H007_DONE PASS count='+tests.toString());
    }catch(e){const err=e as BusinessError;this.status='H007 '+stage+': '+err.message;console.error('H007_FAIL '+stage+' '+err.message);}
    finally{if(tls!==undefined){try{await tls.close();}catch(e){}}this.busy=false;}
  }
  build() {
    Column({space:12}) {
      Text(this.status).fontSize(16)
      Button('Run H007 BEP test').enabled(!this.busy).onClick(() => { this.run(); })
    }.padding(12)
  }
}

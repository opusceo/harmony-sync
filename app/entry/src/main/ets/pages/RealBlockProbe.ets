import { Stream, Hello, BepFrame, helloFrame, frame, closeBody, readClose, hex, deviceID, clusterBody, verifyCluster, decodeIndex, encodeIndex, FileIndex, FileInfo, encodeRequest, decodeResponse, VerifiedRequests } from '@harmonysync/core';
import { common } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { socket } from '@kit.NetworkKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { cert } from '@kit.DeviceCertificateKit';
import { runAllIntegrityTests } from './IntegrityTests';
import { FIX_NAME, FIX_SIZE, FIX_PERMS, FIX_MTIME_S, FIX_MTIME_NS, FIX_HASHES, FIX_OFFSETS, FIX_LENGTHS } from './RealIndexFixtures';

@Component
export struct RealBlockProbe {
  @State status:string='H009.5: ready';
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
  private async tick():Promise<void>{await new Promise<void>((resolve)=>{setTimeout(()=>{resolve();},10);});}
  private checkIndex(index:FileIndex):FileInfo{
    if(index.folder!=='h008-lab'||index.files.length!==1){throw new Error('unexpected index folder/file count');}
    const f:FileInfo=index.files[0];
    if(f.name!==FIX_NAME||f.size!==FIX_SIZE||f.type!==0||f.deleted||f.invalid||f.noPermissions){throw new Error('unexpected file metadata');}
    if(f.permissions!==FIX_PERMS||f.modifiedS!==FIX_MTIME_S||f.modifiedNs!==FIX_MTIME_NS){throw new Error('permissions/mtime mismatch');}
    if(f.sequence==='0'||f.version.length!==1||f.version[0].value==='0'||f.modifiedBy!==f.version[0].id){throw new Error('version metadata missing/mismatch');}
    if(f.blockSize!==131072||f.blocks.length!==FIX_HASHES.length){throw new Error('block count/nominal size mismatch');}
    for(let i=0;i<f.blocks.length;i++){
      const b=f.blocks[i];
      if(b.offset!==FIX_OFFSETS[i]||b.size!==FIX_LENGTHS[i]||hex(b.hash)!==FIX_HASHES[i]){throw new Error('block metadata/hash mismatch '+i.toString());}
      console.info('H0095_BLOCK PASS n='+i.toString()+' offset='+b.offset+' size='+b.size.toString()+' sha256='+hex(b.hash));
    }
    console.info('H0095_FILE PASS name='+f.name+' size='+f.size+' perms='+f.permissions.toString()+' mtime='+f.modifiedS+'.'+f.modifiedNs.toString()+' sequence='+f.sequence+' version='+f.version[0].id+':'+f.version[0].value);
    return f;
  }
  private async run():Promise<void>{
    if(this.busy){return;}this.busy=true;
    let tls:socket.TLSSocket|undefined=undefined;let stage='regression';
    let tracker:VerifiedRequests|undefined=undefined;
    try{
      const counts=await runAllIntegrityTests();console.info('H0095_REGRESSION '+counts);
      stage='identity';
      const local=await this.sha(await this.raw('client.der'));
      const remote=await this.sha(await this.raw('server.der'));
      if(deviceID(local)!=='3KCCYV2-2NFZ5IG-YEHMNTD-2WSIYPS-27N7G35-553POL4-CJJWCFE-JYCJYA6'||deviceID(remote)!=='2QQDYY2-OIFO3MN-LPVUQH6-QQORGV6-VUJSOKS-BDPM2XF-7EUXIBX-Y5BYJQL'){throw new Error('identity mismatch');}
      const cluster=clusterBody(local,remote);
      stage='TLS';
      const opts:socket.TLSSecureOptions={ca:await this.pem('trusted.pem'),cert:await this.pem('client.pem'),key:await this.pem('client.key'),protocols:[socket.Protocol.TLSv13],isBidirectionalAuthentication:true};
      const sock:socket.TLSSocket=socket.constructTLSSocketInstance();tls=sock;
      await sock.bind({address:'0.0.0.0',port:0,family:1});
      const stream=new Stream();let failed='';
      sock.on('message',(m:socket.SocketMessageInfo)=>{try{stream.push(new Uint8Array(m.message));}catch(e){const err=e as Error;failed=err.message;}});
      sock.on('error',(e:BusinessError)=>{failed=e.code.toString()+' '+e.message;});
      await sock.connect({address:{address:'10.0.2.2',port:18788,family:1},secureOptions:opts,ALPNProtocols:['bep/1.0'],skipRemoteValidation:false,timeout:5000});
      const protocol:string=await sock.getProtocol();if(protocol!=='TLSv1.3'){throw new Error('TLS version');}
      const peer:cert.EncodingBlob=await sock.getRemoteCertificate();
      const x509=await cert.createX509Cert(peer);const encoded=await x509.getEncoded();
      if(hex(await this.sha(encoded.data))!==hex(remote)){throw new Error('server certificate rejected');}
      stage='Hello';
      const h:Hello={deviceName:'Harmony H008 Lab',clientName:'harmony-sync-native',clientVersion:'0.0.1'};
      await sock.send(helloFrame(h).buffer);
      const deadline=Date.now()+15000;
      let hello:Hello|null=null;
      while(hello===null&&failed===''&&Date.now()<deadline){
        hello=stream.nextHello();if(hello===null){await this.tick();}
      }
      if(hello===null||failed!==''||hello.clientName.toLowerCase()!=='syncthing'){throw new Error('Hello incomplete '+failed);}
      stream.authorize();console.info('H0095_HELLO PASS '+hello.clientName+' '+hello.clientVersion+' '+protocol);
      stage='ClusterConfig';await sock.send(frame(0,cluster).buffer);
      let received:BepFrame|null=null;
      while(received===null&&failed===''&&Date.now()<deadline){received=stream.nextFrame();if(received===null){await this.tick();}}
      if(received===null||failed!==''||received.messageType!==0){throw new Error('cluster incomplete '+failed);}
      verifyCluster(received.body,local,remote);console.info('H0095_CLUSTER PASS');
      stage='Index';const empty:FileIndex={folder:'h008-lab',files:[]};
      await sock.send(frame(1,encodeIndex(empty)).buffer);console.info('H0095_SENT empty Index');
      let selected:FileInfo|null=null;
      while(selected===null&&failed===''&&Date.now()<deadline){
        const msg=stream.nextFrame();
        if(msg===null){await this.tick();continue;}
        console.info('H0095_FRAME type='+msg.messageType.toString()+' bytes='+msg.body.length.toString());
        if(msg.messageType===6){await sock.send(frame(6,new Uint8Array(0)).buffer);continue;}
        if(msg.messageType===7){throw new Error('peer close '+readClose(msg.body));}
        if(msg.messageType!==1){throw new Error('expected full Index');}
        console.info('H0095_INDEX_HEX '+hex(msg.body));
        selected=this.checkIndex(decodeIndex(msg.body,'h008-lab'));
      }
      if(selected===null||failed!==''){throw new Error('index incomplete '+failed);}
      stage='Request';
      const pending=new VerifiedRequests('h008-lab');tracker=pending;
      // Use nonzero offset to exercise real block selection, not just file prefix.
      const q=pending.issue(selected,1);
      const request=encodeRequest(q);
      console.info('H0095_REQUEST id='+q.id.toString()+' offset='+q.offset+' size='+q.size.toString()+' block='+q.blockNo.toString()+' sha256='+hex(q.hash));
      console.info('H0095_REQUEST_HEX '+hex(request));
      const started=Date.now();
      await sock.send(frame(3,request).buffer);
      stage='Response';
      const responseDeadline=Date.now()+15000;
      let done=false;
      while(!done&&failed===''&&Date.now()<responseDeadline){
        const msg=stream.nextFrame();
        if(msg===null){await this.tick();continue;}
        if(msg.messageType===6){await sock.send(frame(6,new Uint8Array(0)).buffer);continue;}
        if(msg.messageType===7){throw new Error('peer close '+readClose(msg.body));}
        if(msg.messageType!==4){throw new Error('expected Response, got '+msg.messageType.toString());}
        const response=decodeResponse(msg.body);
        console.info('H0095_RESPONSE id='+response.id.toString()+' code='+response.code.toString()+' bytes='+response.data.length.toString()+' payload='+msg.body.length.toString());
        stage='Integrity';
        const verified=await pending.accept(response);
        const b=verified.bytes();const meta=verified.request();
        const actual=hex(await this.sha(b));
        if(actual!==FIX_HASHES[1]||meta.offset!==FIX_OFFSETS[1]||meta.size!==FIX_LENGTHS[1]||meta.id!==q.id||meta.name!==FIX_NAME){throw new Error('verified result mismatch');}
        if(b.length!==131072){throw new Error('unexpected verified size');}
        for(let i=0;i<b.length;i++){if(b[i]!==255-i%256){throw new Error('independent byte pattern mismatch');}}
        if(pending.count()!==0||pending.reservedBytes()!==0||failed!==''){throw new Error('pending state/error');}
        console.info('H0095_VERIFIED PASS bytes='+b.length.toString()+' sha256='+actual+' elapsed_ms='+(Date.now()-started).toString());
        done=true;
      }
      if(!done||failed!==''){throw new Error('response incomplete '+failed);}
      pending.close();
      stage='Close';await sock.send(frame(7,closeBody('H009.5 complete')).buffer);
      this.status='H009.5 PASS: verified 128 KiB';console.info('H0095_DONE PASS');
    }catch(e){const err=e as BusinessError;this.status='H009.5 FAIL '+stage;console.error('H0095_FAIL '+stage+' '+err.message);}
    finally{if(tracker!==undefined){tracker.close();}if(tls!==undefined){try{await tls.close();}catch(e){}}this.busy=false;}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run H009.5 real block').enabled(!this.busy).onClick(()=>{this.run();})
    }.padding(12)
  }
}

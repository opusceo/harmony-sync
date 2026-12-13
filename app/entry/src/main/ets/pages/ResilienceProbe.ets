import { Stream, Hello, BepFrame, helloFrame, frame, closeBody, readClose, hex, deviceID, clusterBody, verifyCluster, decodeIndex, encodeIndex, FileIndex, FileInfo, encodeRequest, decodeResponse, VerifiedRequests, SandboxAssembly } from '@harmonysync/core';
import { common } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { socket } from '@kit.NetworkKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { cert } from '@kit.DeviceCertificateKit';
import { fileIo } from '@kit.CoreFileKit';
import { ASSEMBLY_SHA } from './AssemblyFixtures';
import { runAllAssemblyTests } from './AssemblyTests';
import { FIX_NAME, FIX_SIZE, FIX_PERMS, FIX_MTIME_S, FIX_MTIME_NS, FIX_HASHES, FIX_OFFSETS, FIX_LENGTHS } from './RealIndexFixtures';

@Component
export struct ResilienceProbe {
  @State status:string='H010.3: ready';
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
      console.info('H0103_BLOCK PASS n='+i.toString()+' offset='+b.offset+' size='+b.size.toString()+' sha256='+hex(b.hash));
    }
    console.info('H0103_FILE PASS name='+f.name+' size='+f.size+' perms='+f.permissions.toString()+' mtime='+f.modifiedS+'.'+f.modifiedNs.toString()+' sequence='+f.sequence+' version='+f.version[0].id+':'+f.version[0].value);
    return f;
  }
  private async attempt(port:number,label:string):Promise<boolean>{
    let tls:socket.TLSSocket|undefined=undefined;let stage='regression';
    let tracker:VerifiedRequests|undefined=undefined;
    let assembly:SandboxAssembly|undefined=undefined;let committed=false;let session='';let passed=false;let root='';
    try{
      const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
      root=ctx.filesDir;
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
      await sock.connect({address:{address:'10.0.2.2',port:port,family:1},secureOptions:opts,ALPNProtocols:['bep/1.0'],skipRemoteValidation:false,timeout:5000});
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
      stream.authorize();console.info('H0103_HELLO PASS '+hello.clientName+' '+hello.clientVersion+' '+protocol);
      stage='ClusterConfig';await sock.send(frame(0,cluster).buffer);
      let received:BepFrame|null=null;
      while(received===null&&failed===''&&Date.now()<deadline){received=stream.nextFrame();if(received===null){await this.tick();}}
      if(received===null||failed!==''||received.messageType!==0){throw new Error('cluster incomplete '+failed);}
      verifyCluster(received.body,local,remote);console.info('H0103_CLUSTER PASS');
      stage='Index';const empty:FileIndex={folder:'h008-lab',files:[]};
      await sock.send(frame(1,encodeIndex(empty)).buffer);console.info('H0103_SENT empty Index');
      let selected:FileInfo|null=null;
      while(selected===null&&failed===''&&Date.now()<deadline){
        const msg=stream.nextFrame();
        if(msg===null){await this.tick();continue;}
        console.info('H0103_FRAME type='+msg.messageType.toString()+' bytes='+msg.body.length.toString());
        if(msg.messageType===6){await sock.send(frame(6,new Uint8Array(0)).buffer);continue;}
        if(msg.messageType===7){throw new Error('peer close '+readClose(msg.body));}
        if(msg.messageType!==1){throw new Error('expected full Index');}
        console.info('H0103_INDEX_HEX '+hex(msg.body));
        selected=this.checkIndex(decodeIndex(msg.body,'h008-lab'));
      }
      if(selected===null||failed!==''){throw new Error('index incomplete '+failed);}
      stage='Assembly';
      session='h010-resilience-'+label+'-'+Date.now().toString();
      const target=await SandboxAssembly.create(ctx.filesDir,session,'h008-lab',selected,ASSEMBLY_SHA);
      assembly=target;
      const pending=new VerifiedRequests('h008-lab');tracker=pending;
      // Sequential request order deliberately differs from disk order.
      const order:number[]=[2,0,1];
      const started=Date.now();
      for(let k=0;k<order.length;k++){
        const i=order[k];stage='Request';
        const q=pending.issue(selected,i);
        const request=encodeRequest(q);
        console.info('H0103_REQUEST id='+q.id.toString()+' offset='+q.offset+' size='+q.size.toString()+' block='+i.toString());
        console.info('H0103_REQUEST_HEX '+hex(request));
        await sock.send(frame(3,request).buffer);
        stage='Response';
        const responseDeadline=Date.now()+5000;
        let done=false;
        while(!done&&failed===''&&Date.now()<responseDeadline){
          const msg=stream.nextFrame();
          if(msg===null){await this.tick();continue;}
          if(msg.messageType===6){await sock.send(frame(6,new Uint8Array(0)).buffer);continue;}
          if(msg.messageType===7){throw new Error('peer close '+readClose(msg.body));}
          if(msg.messageType!==4){throw new Error('expected Response, got '+msg.messageType.toString());}
          const response=decodeResponse(msg.body);
          console.info('H0103_RESPONSE id='+response.id.toString()+' code='+response.code.toString()+' bytes='+response.data.length.toString()+' payload='+msg.body.length.toString());
          stage='Integrity';
          const verified=await pending.accept(response);
          const meta=verified.request();
          if(meta.blockNo!==i||meta.id!==q.id||meta.name!==FIX_NAME||hex(meta.hash)!==FIX_HASHES[i]){throw new Error('verified metadata mismatch');}
          if(pending.count()!==0||pending.reservedBytes()!==0||failed!==''){throw new Error('pending state/error');}
          stage='Write';
          await target.add(verified);
          console.info('H0103_WRITTEN '+label+' PASS block='+i.toString()+' bytes='+meta.size.toString()+' sha256='+hex(meta.hash)+' total='+target.received().toString());
          if(await fileIo.access(target.finalPath())){throw new Error('premature publication');}
          done=true;
        }
        if(!done||failed!==''){throw new Error('response incomplete '+failed);}
      }
      pending.close();
      stage='Commit';
      if(label!=='recovery'){throw new Error('unexpected complete negative transfer');}
      if(!target.complete()||target.received()!==Number(FIX_SIZE)){throw new Error('coverage mismatch');}
      const path=await target.commit();committed=true;
      if(await fileIo.access(ctx.filesDir+'/'+session+'/.partial')){throw new Error('temporary file remains');}
      stage='Readback';
      const fd=await fileIo.open(path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
      try{
        const st=await fileIo.stat(fd.fd);
        if(!st.isFile()||st.size!==Number(FIX_SIZE)){throw new Error('published size mismatch');}
        const md=cryptoFramework.createMd('SHA256');
        const tail=new Uint8Array([72,48,48,57,52,45,102,105,110,97,108,45,98,108,111,99,107]);
        let pos=0;
        while(pos<st.size){
          const buf=new ArrayBuffer(Math.min(65536,st.size-pos));
          const n=await fileIo.read(fd.fd,buf,{offset:pos});
          if(n<=0||n>buf.byteLength){throw new Error('short readback');}
          const data=new Uint8Array(buf,0,n);
          for(let j=0;j<n;j++){
            const offset=pos+j;
            const expected=offset<131072?offset%256:(offset<262144?255-offset%256:tail[offset-262144]);
            if(data[j]!==expected){throw new Error('readback byte mismatch');}
          }
          await md.update({data:data});pos+=n;
        }
        const digest=await md.digest();
        if(hex(digest.data)!==ASSEMBLY_SHA){throw new Error('readback hash mismatch');}
        console.info('H0103_DISK PASS bytes='+pos.toString()+' sha256='+hex(digest.data)+' elapsed_ms='+(Date.now()-started).toString());
      }finally{await fileIo.close(fd);}
      console.info('H0103_PUBLISHED '+path);
      stage='Close';await sock.send(frame(7,closeBody('H010.3 complete')).buffer);
      passed=true;console.info('H0103_RECOVERY PASS');
    }catch(e){
      const err=e as BusinessError;
      console.info('H0103_CASE_ERROR '+label+' stage='+stage+' '+err.message);
      if(assembly!==undefined&&assembly.received()===17&&!committed){
        if(label==='interrupt'&&stage==='Response'&&err.message.startsWith('response incomplete')){passed=true;}
        if(label==='corrupt'&&stage==='Integrity'&&err.message==='block hash mismatch'){passed=true;}
        if(await fileIo.access(assembly.finalPath())){passed=false;}
      }
    }finally{
      if(tracker!==undefined){tracker.close();}
      if(assembly!==undefined&&!committed){
        try{
          await assembly.abort();
          if(await fileIo.access(root+'/'+session)){throw new Error('transaction remains');}
          console.info('H0103_CLEANUP '+label+' PASS');
        }catch(e){passed=false;console.error('H0103_CLEANUP_FAIL '+label+' '+(e as Error).message);}
      }
      if(tls!==undefined){try{await tls.close();}catch(e){}}
    }
    console.info('H0103_CASE '+label+' '+(passed?'PASS':'FAIL'));
    return passed;
  }
  private async reopen():Promise<void>{
    const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
    const path=ctx.filesDir+'/h010-sync-1796073995693/h0094-žluťoučký.bin';
    const fd=await fileIo.open(path,fileIo.OpenMode.READ_ONLY|fileIo.OpenMode.NOFOLLOW);
    try{
      const st=await fileIo.stat(fd.fd);
      if(!st.isFile()||st.size!==262161){throw new Error('retained size mismatch');}
      const md=cryptoFramework.createMd('SHA256');let pos=0;
      while(pos<st.size){
        const b=new ArrayBuffer(Math.min(65536,st.size-pos));
        const n=await fileIo.read(fd.fd,b,{offset:pos});
        if(n<=0||n>b.byteLength){throw new Error('retained short read');}
        await md.update({data:new Uint8Array(b,0,n)});pos+=n;
      }
      const d=await md.digest();
      if(hex(d.data)!==ASSEMBLY_SHA){throw new Error('retained hash mismatch');}
      console.info('H0103_REOPEN PASS bytes='+pos.toString()+' sha256='+hex(d.data));
    }finally{await fileIo.close(fd);}
  }
  private async run():Promise<void>{
    if(this.busy){return;}this.busy=true;
    try{
      const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
      const counts=await runAllAssemblyTests(ctx.filesDir);console.info('H0103_REGRESSION '+counts);
      await this.reopen();
      let n=1;
      if(await this.attempt(18789,'interrupt')){n++;}
      if(await this.attempt(18790,'corrupt')){n++;}
      if(await this.attempt(18788,'recovery')){n++;}
      await this.reopen();
      this.status='H010.3 '+n.toString()+'/4';console.info('H0103_DONE '+n.toString()+'/4');
    }catch(e){this.status='H010.3 FAIL';console.error('H0103_FAIL '+(e as Error).message);}
    finally{this.busy=false;}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run H010.3 resilience').enabled(!this.busy).onClick(()=>{this.run();})
    }.padding(12)
  }
}

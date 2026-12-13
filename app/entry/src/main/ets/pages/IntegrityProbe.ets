import { runAllIntegrityTests } from './IntegrityTests';
@Component
export struct IntegrityProbe {
  @State status:string='H009.3: ready';
  @State busy:boolean=false;
  private async run():Promise<void>{
    if(this.busy){return;}this.busy=true;
    try{const counts=await runAllIntegrityTests();this.status='H009.3 PASS '+counts;console.info('H0093_DONE PASS '+counts);}
    catch(e){const err=e as Error;this.status='H009.3 FAIL '+err.message;console.error('H0093_FAIL '+err.message+' '+err.stack);}
    finally{this.busy=false;}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run H009.3 integrity tests').enabled(!this.busy).onClick(()=>{this.run();})
    }.padding(12)
  }
}

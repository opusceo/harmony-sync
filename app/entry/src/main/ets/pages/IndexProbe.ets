import { runAllIndexTests } from './IndexTests';
@Component
export struct IndexProbe {
  @State status:string='H009.1: ready';
  @State busy:boolean=false;
  private run():void {
    if(this.busy){return;}this.busy=true;
    try{
      const counts=runAllIndexTests();
      this.status='H009.1 PASS '+counts;
      console.info('H0091_DONE PASS regression/index='+counts);
    }catch(e){const err=e as Error;this.status='H009.1 FAIL '+err.message;console.error('H0091_FAIL '+err.message+' '+err.stack);}
    finally{this.busy=false;}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run H009.1 index tests').enabled(!this.busy).onClick(()=>{this.run();})
    }.padding(12)
  }
}

import { runAllBlockTests } from './BlockTests';
@Component
export struct BlockProbe {
  @State status:string='H009.2: ready';
  @State busy:boolean=false;
  private run():void {
    if(this.busy){return;}this.busy=true;
    try{
      const counts=runAllBlockTests();
      this.status='H009.2 PASS '+counts;
      console.info('H0092_DONE PASS regression/index='+counts);
    }catch(e){const err=e as Error;this.status='H009.2 FAIL '+err.message;console.error('H0092_FAIL '+err.message+' '+err.stack);}
    finally{this.busy=false;}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run H009.2 block tests').enabled(!this.busy).onClick(()=>{this.run();})
    }.padding(12)
  }
}

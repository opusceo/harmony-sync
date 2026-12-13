import { common } from '@kit.AbilityKit';
import { runAllAssemblyTests } from './AssemblyTests';
@Component
export struct AssemblyProbe {
  @State status:string='H010.1: ready';
  @State busy:boolean=false;
  private async run():Promise<void>{
    if(this.busy){return;}this.busy=true;
    try{
      const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
      const counts=await runAllAssemblyTests(ctx.filesDir);
      this.status='H010.1 PASS '+counts;console.info('H0101_DONE PASS '+counts);
    }catch(e){const err=e as Error;this.status='H010.1 FAIL '+err.message;console.error('H0101_FAIL '+err.message+' '+err.stack);}
    finally{this.busy=false;}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run H010.1 assembly tests').enabled(!this.busy).onClick(()=>{this.run();})
    }.padding(12)
  }
}

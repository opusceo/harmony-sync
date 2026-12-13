import { common } from '@kit.AbilityKit';
import { prepareCatalog, reopenCatalog } from './CatalogTests';
import { runAllAssemblyTests } from './AssemblyTests';
@Component
export struct CatalogProbe {
  @State status:string='H011.2a ready';
  @State busy:boolean=false;
  private async run(reopen:boolean):Promise<void>{
    if(this.busy){return;}this.busy=true;
    try{
      const ctx=this.getUIContext().getHostContext() as common.UIAbilityContext;
      if(reopen){const n=await reopenCatalog(ctx);this.status='H011.2a reopen PASS '+n.toString();console.info('H0112A_DONE PASS '+n.toString());}
      else{
        const prev=await runAllAssemblyTests(ctx.filesDir);console.info('H0112A_REGRESSION '+prev);
        const n=await prepareCatalog(ctx);this.status='Ready for process restart '+n.toString();
      }
    }catch(e){const err=e as Error;this.status='H011.2a FAIL '+err.message;console.error('H0112A_FAIL '+err.message+' '+err.stack);}
    finally{this.busy=false;}
  }
  build(){
    Column({space:12}){
      Text(this.status).fontSize(16)
      Button('Run H011.2a catalog').enabled(!this.busy).onClick(()=>{this.run(false);})
      Button('Verify H011.2a restart').enabled(!this.busy).onClick(()=>{this.run(true);})
    }.padding(12)
  }
}

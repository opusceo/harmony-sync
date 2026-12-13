import { UIAbility } from '@kit.AbilityKit';
import { window } from '@kit.ArkUI';
import { CoreLog, CoreLogLevel } from '@harmonysync/core';

/**
 * Laboratory target. It installs the core logging sink, so every diagnostic
 * line of the core reaches the device log exactly as before. The production
 * target (app/entry_prod) never installs a sink and therefore logs nothing
 * from the core.
 */
export default class EntryAbility extends UIAbility {
  onCreate(): void {
    CoreLog.install((level: CoreLogLevel, line: string): void => {
      if (level === 'error') {
        console.error(line);
      } else if (level === 'warn') {
        console.warn(line);
      } else {
        console.info(line);
      }
    });
  }

  onWindowStageCreate(stage: window.WindowStage): void {
    stage.loadContent('pages/Index');
  }
}

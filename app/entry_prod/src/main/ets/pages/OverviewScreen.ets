import { formatClock } from '../model/AppViewModel';

/**
 * Screen 1 of 4: user-friendly 3-step onboarding guide and last backup summary.
 *
 * Every state is derived from the adapter and stores owned by Index. Technical
 * diagnostics live in the collapsible section on SettingsScreen.
 */
@ComponentV2
export struct OverviewScreen {
  @Param restartDemanded: boolean | undefined = undefined;
  @Param peerReady: boolean = false;
  @Param folderSelected: boolean = false;
  @Param backupPhaseKey: string = 'backup_phase_idle';
  @Param historyState: string = 'loading';
  @Param outcomeHeadline: string = '';
  @Param lastBackupMs: number | undefined = undefined;
  @Param cancelEnabled: boolean = false;
  @Event onOpenDevices: () => void = () => {};
  @Event onOpenBackup: () => void = () => {};
  @Event onCancel: () => void = () => {};

  private canStartStepThree(): boolean {
    return this.peerReady && this.folderSelected && this.restartDemanded !== true;
  }

  private hasBackupResult(): boolean {
    return this.backupPhaseKey !== 'backup_phase_idle'
      || (this.historyState !== 'none' && this.historyState !== 'loading')
      || this.outcomeHeadline !== '';
  }

  private phaseLabel(): Resource {
    switch (this.backupPhaseKey) {
      case 'backup_phase_running': return $r('app.string.backup_phase_running');
      case 'backup_phase_cancelling': return $r('app.string.backup_phase_cancelling');
      case 'backup_phase_cancelled': return $r('app.string.backup_phase_cancelled');
      case 'backup_phase_offered': return $r('app.string.backup_phase_offered');
      case 'backup_phase_failed': return $r('app.string.backup_phase_failed');
      case 'backup_phase_busy': return $r('app.string.backup_phase_busy');
      case 'backup_phase_uncertain': return $r('app.string.backup_phase_uncertain');
      case 'backup_phase_restart': return $r('app.string.backup_phase_restart');
      default: return $r('app.string.overview_last_backup_none');
    }
  }

  private historyLabel(): Resource {
    switch (this.historyState) {
      case 'none':
      case 'loading':
        return $r('app.string.overview_last_backup_none');
      case 'corrupt': return $r('app.string.history_corrupt');
      case 'interrupted': return $r('app.string.history_interrupted');
      case 'unreadable': return $r('app.string.history_unreadable');
      case 'uncertain': return $r('app.string.history_uncertain');
      case 'restored': return $r('app.string.history_restored');
      default: return $r('app.string.overview_last_backup_none');
    }
  }

  @Builder
  stepBadge(done: boolean, ready: boolean) {
    Text(done ? $r('app.string.overview_step_done') :
      ready ? $r('app.string.overview_step_ready') : $r('app.string.overview_step_todo'))
      .fontSize(12)
      .fontWeight(FontWeight.Bold)
      .fontColor(done ? $r('app.color.status_ok_text') :
        ready ? $r('app.color.accent') : $r('app.color.text_secondary'))
      .backgroundColor(done ? $r('app.color.status_ok_bg') :
        ready ? $r('app.color.accent_soft') : $r('app.color.chip_neutral_bg'))
      .borderRadius(12)
      .padding({ left: 10, right: 10, top: 4, bottom: 4 })
  }

  @Builder
  stepRow(
    stepNumber: string,
    title: Resource,
    done: boolean,
    ready: boolean,
    actionLabel: Resource,
    actionEnabled: boolean,
    primaryAction: boolean,
    onAction: () => void
  ) {
    Column({ space: 8 }) {
      Row({ space: 10 }) {
        Text(stepNumber)
          .width(24)
          .height(24)
          .textAlign(TextAlign.Center)
          .fontSize(13)
          .fontWeight(FontWeight.Bold)
          .fontColor(done ? $r('app.color.status_ok_text') : $r('app.color.accent'))
          .backgroundColor(done ? $r('app.color.status_ok_bg') : $r('app.color.accent_soft'))
          .borderRadius(12)
        Text(title)
          .fontSize(15)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.text_primary'))
          .layoutWeight(1)
        this.stepBadge(done, ready)
      }
      .width('100%')
      .alignItems(VerticalAlign.Center)

      Button(actionLabel)
        .width('100%')
        .constraintSize({ minHeight: 42 })
        .borderRadius(21)
        .fontSize(14)
        .fontWeight(FontWeight.Bold)
        .backgroundColor(!actionEnabled ? $r('app.color.button_disabled_bg') :
          primaryAction ? $r('app.color.accent') : $r('app.color.chip_neutral_bg'))
        .fontColor(!actionEnabled ? $r('app.color.button_disabled_text') :
          primaryAction ? $r('app.color.on_accent') : $r('app.color.accent'))
        .enabled(actionEnabled)
        .onClick(() => { onAction(); })
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  build() {
    Scroll() {
      Column({ space: 12 }) {
        if (this.restartDemanded === true) {
          Column({ space: 6 }) {
            Text($r('app.string.restart_title'))
              .fontSize(15)
              .fontWeight(FontWeight.Bold)
              .fontColor($r('app.color.status_warn_text'))
            Text($r('app.string.restart_text'))
              .fontSize(12)
              .fontColor($r('app.color.text_secondary'))
          }
          .width('100%')
          .padding(16)
          .borderRadius(16)
          .backgroundColor($r('app.color.status_warn_bg'))
          .alignItems(HorizontalAlign.Start)
        }

        Column({ space: 12 }) {
          Text($r('app.string.overview_guide_title'))
            .fontSize(16)
            .fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.text_primary'))
            .width('100%')

          this.stepRow(
            '1',
            $r('app.string.overview_step_pair_title'),
            this.peerReady,
            false,
            $r('app.string.overview_step_pair_action'),
            true,
            !this.peerReady,
            () => { this.onOpenDevices(); }
          )

          Divider().color($r('app.color.divider'))

          this.stepRow(
            '2',
            $r('app.string.overview_step_folder_title'),
            this.folderSelected,
            false,
            $r('app.string.overview_step_folder_action'),
            true,
            this.peerReady && !this.folderSelected,
            () => { this.onOpenBackup(); }
          )

          Divider().color($r('app.color.divider'))

          this.stepRow(
            '3',
            $r('app.string.overview_step_backup_title'),
            false,
            this.canStartStepThree(),
            $r('app.string.overview_step_backup_action'),
            this.canStartStepThree(),
            this.canStartStepThree(),
            () => { this.onOpenBackup(); }
          )
        }
        .width('100%')
        .padding(16)
        .borderRadius(16)
        .backgroundColor($r('app.color.card_background'))
        .alignItems(HorizontalAlign.Start)

        Column({ space: 8 }) {
          Row({ space: 10 }) {
            Image($r('app.media.sync_clock'))
              .width(36)
              .height(36)
              .padding(7)
              .borderRadius(12)
              .backgroundColor($r('app.color.accent_soft'))
              .accessibilityLevel('no')
            Text($r('app.string.backup_status_title'))
              .fontSize(16)
              .fontWeight(FontWeight.Bold)
              .fontColor($r('app.color.text_primary'))
              .layoutWeight(1)
          }
          .width('100%')
          .alignItems(VerticalAlign.Center)

          if (!this.hasBackupResult()) {
            Text($r('app.string.overview_last_backup_none'))
              .fontSize(13)
              .lineHeight(19)
              .fontColor($r('app.color.text_secondary'))
              .width('100%')
          } else {
            Text(this.backupPhaseKey === 'backup_phase_idle' ? this.historyLabel() : this.phaseLabel())
              .fontSize(13)
              .fontWeight(FontWeight.Medium)
              .lineHeight(19)
              .fontColor($r('app.color.text_primary'))
              .width('100%')
            if (this.outcomeHeadline !== '') {
              Text(this.outcomeHeadline)
                .fontSize(13)
                .lineHeight(19)
                .fontColor($r('app.color.text_secondary'))
                .width('100%')
            }
            if (this.lastBackupMs !== undefined) {
              Row() {
                Text($r('app.string.operation_state_changed'))
                  .fontSize(12)
                  .fontColor($r('app.color.text_tertiary'))
                  .layoutWeight(1)
                Text(formatClock(this.lastBackupMs))
                  .fontSize(12)
                  .fontColor($r('app.color.text_secondary'))
                  .textAlign(TextAlign.End)
                  .layoutWeight(1)
              }
              .width('100%')
              .accessibilityGroup(true)
            }
          }
        }
        .width('100%')
        .padding(16)
        .borderRadius(16)
        .backgroundColor($r('app.color.card_background'))
        .alignItems(HorizontalAlign.Start)

        if (this.cancelEnabled) {
          Button($r('app.string.action_cancel'))
            .width('100%')
            .height(48)
            .fontSize(15)
            .fontWeight(FontWeight.Bold)
            .backgroundColor($r('app.color.chip_neutral_bg'))
            .fontColor($r('app.color.status_error_text'))
            .enabled(this.cancelEnabled)
            .onClick(() => { this.onCancel(); })
        }
      }
      .width('100%')
      .padding({ left: 16, right: 16, bottom: 20 })
    }
    .width('100%')
    .height('100%')
    .align(Alignment.Top)
    .scrollBar(BarState.Off)
  }
}

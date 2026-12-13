/**
 * Main screen (tab 1 of 2): unified 3-step manual one-way backup home screen.
 *
 * Everything shown comes from BackupViewModel (codes and resource keys) and from
 * the P3 outcome text of the core (four separate claims, never "backed up").
 * The screen holds no business state of its own beyond collapsible helper UI,
 * and performs no I/O: every action is an event that Index runs against the
 * folder keeper and the adapter.
 *
 * Grant revocation (G1, G3) always asks for confirmation first. A cancellation
 * request is shown as "cancelling" until the start has really ended.
 */
import { BackupView } from '../model/BackupViewModel';

function phaseText(key: string): Resource {
  switch (key) {
    case 'backup_phase_running': return $r('app.string.backup_phase_running');
    case 'backup_phase_cancelling': return $r('app.string.backup_phase_cancelling');
    case 'backup_phase_cancelled': return $r('app.string.backup_phase_cancelled');
    case 'backup_phase_offered': return $r('app.string.backup_phase_offered');
    case 'backup_phase_failed': return $r('app.string.backup_phase_failed');
    case 'backup_phase_busy': return $r('app.string.backup_phase_busy');
    case 'backup_phase_uncertain': return $r('app.string.backup_phase_uncertain');
    case 'backup_phase_restart': return $r('app.string.backup_phase_restart');
    default: return $r('app.string.backup_phase_idle');
  }
}

function folderText(key: string): Resource {
  switch (key) {
    case 'folder_selected': return $r('app.string.folder_selected');
    case 'folder_none': return $r('app.string.folder_none');
    case 'folder_revoked': return $r('app.string.folder_revoked');
    case 'folder_uncertain': return $r('app.string.folder_uncertain');
    case 'folder_record_bad': return $r('app.string.folder_record_bad');
    default: return $r('app.string.value_unknown');
  }
}

function adviceText(key: string): Resource {
  switch (key) {
    case 'advice_restart': return $r('app.string.advice_restart');
    case 'advice_retry': return $r('app.string.advice_retry');
    case 'advice_generation_full': return $r('app.string.advice_generation_full');
    default: return $r('app.string.advice_fix');
  }
}

@ComponentV2
export struct BackupScreen {
  @Param view: BackupView | undefined = undefined;
  @Param restartDemanded: boolean | undefined = undefined;
  @Param deviceStage: string = 'loading';
  @Param peerName: string = '';
  /** The P3 outcome text of the last offered result (headline and claim lines); empty when there is none. */
  @Param historyState: string = 'loading';
  @Param outcomeHeadline: string = '';
  @Param outcomeLines: string[] = [];
  @Param knownCount: number = 0;
  /** The stable code of the last folder operation; '' when there is none. */
  @Param folderOpCode: string = '';
  @Event onOpenDevices: () => void = () => {};
  @Event onChoose: () => void = () => {};
  @Event onStart: () => void = () => {};
  @Event onCancel: () => void = () => {};
  @Event onForgetKnown: () => void = () => {};
  @Event onForgetCurrent: () => void = () => {};

  @Local private pcGuideExpanded: boolean = false;

  private peerReady(): boolean {
    return this.deviceStage === 'peer_ready';
  }

  private folderReady(): boolean {
    return this.view !== undefined && this.view.folderKey === 'folder_selected';
  }

  private confirm(title: Resource, message: Resource, action: Resource, run: () => void): void {
    this.getUIContext().showAlertDialog({
      title: title,
      message: message,
      autoCancel: true,
      alignment: DialogAlignment.Center,
      primaryButton: { value: $r('app.string.confirm_cancel'), action: () => {} },
      secondaryButton: { value: action, fontColor: $r('app.color.status_error_text'), action: run }
    });
  }

  private historyLabel(): Resource {
    switch (this.historyState) {
      case 'none':
      case 'loading':
        return $r('app.string.history_none');
      case 'corrupt': return $r('app.string.history_corrupt');
      case 'interrupted': return $r('app.string.history_interrupted');
      case 'unreadable': return $r('app.string.history_unreadable');
      case 'uncertain': return $r('app.string.history_uncertain');
      case 'restored': return $r('app.string.history_restored');
      default: return $r('app.string.history_none');
    }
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

        Text($r('app.string.home_intro'))
          .fontSize(13)
          .lineHeight(19)
          .fontColor($r('app.color.text_secondary'))
          .width('100%')
          .padding({ left: 2, right: 2 })

        if (this.view !== undefined) {
          Column({ space: 12 }) {
            // Step 1: Computer
            Column({ space: 8 }) {
              Row({ space: 10 }) {
                Text('1')
                  .width(24)
                  .height(24)
                  .textAlign(TextAlign.Center)
                  .fontSize(13)
                  .fontWeight(FontWeight.Bold)
                  .fontColor(this.peerReady() ? $r('app.color.status_ok_text') : $r('app.color.accent'))
                  .backgroundColor(this.peerReady() ? $r('app.color.status_ok_bg') : $r('app.color.accent_soft'))
                  .borderRadius(12)
                Text($r('app.string.devices_peer_title'))
                  .fontSize(16)
                  .fontWeight(FontWeight.Bold)
                  .fontColor($r('app.color.text_primary'))
                  .layoutWeight(1)
                Text(this.peerReady() ? $r('app.string.overview_step_done') : $r('app.string.overview_step_todo'))
                  .fontSize(12)
                  .fontWeight(FontWeight.Bold)
                  .fontColor(this.peerReady() ? $r('app.color.status_ok_text') : $r('app.color.text_secondary'))
                  .backgroundColor(this.peerReady() ? $r('app.color.status_ok_bg') : $r('app.color.chip_neutral_bg'))
                  .borderRadius(12)
                  .padding({ left: 10, right: 10, top: 4, bottom: 4 })
              }
              .width('100%')
              .alignItems(VerticalAlign.Center)

              if (this.peerReady()) {
                Text(this.peerName.length > 0 ? this.peerName : $r('app.string.home_peer_verified'))
                  .fontSize(14)
                  .fontWeight(FontWeight.Medium)
                  .fontColor($r('app.color.text_primary'))
                  .width('100%')
                Text($r('app.string.home_peer_verified'))
                  .fontSize(12)
                  .fontColor($r('app.color.text_secondary'))
                  .width('100%')
              } else {
                Text($r('app.string.home_peer_missing_hint'))
                  .fontSize(13)
                  .lineHeight(18)
                  .fontColor($r('app.color.text_secondary'))
                  .width('100%')
              }

              Button(this.peerReady() ? $r('app.string.home_peer_manage') : $r('app.string.home_peer_setup'))
                .width('100%')
                .constraintSize({ minHeight: 46 })
                .borderRadius(23)
                .fontSize(15)
                .fontWeight(FontWeight.Bold)
                .backgroundColor(!this.peerReady() ? $r('app.color.accent') : $r('app.color.chip_neutral_bg'))
                .fontColor(!this.peerReady() ? $r('app.color.on_accent') : $r('app.color.accent'))
                .onClick(() => { this.onOpenDevices(); })
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)

            Divider().color($r('app.color.divider'))

            // Step 2: Source folder
            Column({ space: 8 }) {
              Row({ space: 10 }) {
                Text('2')
                  .width(24)
                  .height(24)
                  .textAlign(TextAlign.Center)
                  .fontSize(13)
                  .fontWeight(FontWeight.Bold)
                  .fontColor(this.folderReady() ? $r('app.color.status_ok_text') : $r('app.color.accent'))
                  .backgroundColor(this.folderReady() ? $r('app.color.status_ok_bg') : $r('app.color.accent_soft'))
                  .borderRadius(12)
                Text($r('app.string.backup_folder_title'))
                  .fontSize(16)
                  .fontWeight(FontWeight.Bold)
                  .fontColor($r('app.color.text_primary'))
                  .layoutWeight(1)
                Text(this.folderReady() ? $r('app.string.overview_step_done') : $r('app.string.overview_step_todo'))
                  .fontSize(12)
                  .fontWeight(FontWeight.Bold)
                  .fontColor(this.folderReady() ? $r('app.color.status_ok_text') : $r('app.color.text_secondary'))
                  .backgroundColor(this.folderReady() ? $r('app.color.status_ok_bg') : $r('app.color.chip_neutral_bg'))
                  .borderRadius(12)
                  .padding({ left: 10, right: 10, top: 4, bottom: 4 })
              }
              .width('100%')
              .alignItems(VerticalAlign.Center)

              Text(folderText(this.view.folderKey))
                .fontSize(13)
                .lineHeight(18)
                .fontColor(this.view.folderKey === 'folder_revoked' || this.view.folderKey === 'folder_uncertain' || this.view.folderKey === 'folder_record_bad'
                  ? $r('app.color.status_warn_text') : $r('app.color.text_secondary'))
                .width('100%')

              if (!this.folderReady()) {
                Text($r('app.string.home_folder_hint'))
                  .fontSize(12)
                  .lineHeight(17)
                  .fontColor($r('app.color.text_tertiary'))
                  .width('100%')
              }

              if (this.folderOpCode !== '') {
                Text(this.folderOpCode)
                  .fontSize(11)
                  .fontFamily('monospace')
                  .fontColor($r('app.color.text_tertiary'))
              }

              if (this.view.offerManagement) {
                Text($r('app.string.backup_history_full'))
                  .fontSize(13)
                  .fontColor($r('app.color.status_warn_text'))
                  .width('100%')
              }

              Button(this.folderReady() ? $r('app.string.backup_change_folder') : $r('app.string.backup_choose'))
                .width('100%')
                .constraintSize({ minHeight: 46 })
                .borderRadius(23)
                .fontSize(15)
                .fontWeight(FontWeight.Bold)
                .backgroundColor(!this.view.canChoose ? $r('app.color.button_disabled_bg') :
                  (this.peerReady() && !this.folderReady()) ? $r('app.color.accent') : $r('app.color.chip_neutral_bg'))
                .fontColor(!this.view.canChoose ? $r('app.color.button_disabled_text') :
                  (this.peerReady() && !this.folderReady()) ? $r('app.color.on_accent') : $r('app.color.accent'))
                .enabled(this.view.canChoose)
                .onClick(() => { this.onChoose(); })
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)

            Divider().color($r('app.color.divider'))

            // Step 3: Start backup
            Column({ space: 8 }) {
              if (this.view.sendingDisabled) {
                Text($r('app.string.backup_sending_disabled'))
                  .lineHeight(19)
                  .padding(14)
                  .borderRadius(12)
                  .backgroundColor($r('app.color.status_warn_bg'))
                  .fontSize(13)
                  .fontColor($r('app.color.status_warn_text'))
                  .width('100%')
              } else {
                Button($r('app.string.backup_start'))
                  .width('100%')
                  .constraintSize({ minHeight: 48 })
                  .borderRadius(24)
                  .fontSize(15)
                  .fontWeight(FontWeight.Bold)
                  .backgroundColor((this.view.canStart && this.peerReady()) ? $r('app.color.accent') : $r('app.color.button_disabled_bg'))
                  .fontColor((this.view.canStart && this.peerReady()) ? $r('app.color.on_accent') : $r('app.color.button_disabled_text'))
                  .enabled(this.view.canStart && this.peerReady())
                  .onClick(() => { this.onStart(); })
                if (!this.peerReady()) {
                  Text($r('app.string.home_need_peer'))
                    .fontSize(12)
                    .fontColor($r('app.color.text_tertiary'))
                    .width('100%')
                    .textAlign(TextAlign.Center)
                } else if (!this.folderReady()) {
                  Text($r('app.string.home_need_folder'))
                    .fontSize(12)
                    .fontColor($r('app.color.text_tertiary'))
                    .width('100%')
                    .textAlign(TextAlign.Center)
                }
              }

              if (this.view.phaseKey === 'backup_phase_running' || this.view.phaseKey === 'backup_phase_cancelling') {
                Text($r('app.string.home_keep_screen_on'))
                  .fontSize(12)
                  .lineHeight(17)
                  .fontColor($r('app.color.accent'))
                  .backgroundColor($r('app.color.accent_soft'))
                  .borderRadius(12)
                  .padding(12)
                  .width('100%')
              }

              if (this.view.canCancel || this.view.phaseKey === 'backup_phase_cancelling') {
                Button($r('app.string.backup_cancel'))
                  .width('100%')
                  .constraintSize({ minHeight: 46 })
                  .borderRadius(23)
                  .fontSize(15)
                  .fontWeight(FontWeight.Bold)
                  .backgroundColor(this.view.canCancel ? $r('app.color.chip_neutral_bg') : $r('app.color.button_disabled_bg'))
                  .fontColor(this.view.canCancel ? $r('app.color.status_error_text') : $r('app.color.button_disabled_text'))
                  .enabled(this.view.canCancel)
                  .onClick(() => { this.onCancel(); })
              }
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
          }
          .width('100%')
          .padding(16)
          .borderRadius(16)
          .backgroundColor($r('app.color.card_background'))
          .alignItems(HorizontalAlign.Start)

          // Last backup status + truthful P3 claims
          Column({ space: 8 }) {
            Row({ space: 10 }) {
              Image($r('app.media.sync_clock'))
                .width(34)
                .height(34)
                .padding(7)
                .borderRadius(10)
                .backgroundColor($r('app.color.accent_soft'))
                .accessibilityLevel('no')
              Column({ space: 2 }) {
                Text($r('app.string.backup_status_title'))
                  .fontSize(15)
                  .fontWeight(FontWeight.Bold)
                  .fontColor($r('app.color.text_primary'))
                Text(this.view.phaseKey === 'backup_phase_idle' ? this.historyLabel() : phaseText(this.view.phaseKey))
                  .fontSize(13)
                  .lineHeight(18)
                  .fontColor($r('app.color.text_secondary'))
                if (this.view.resultCode !== '') {
                  Text(this.view.resultCode)
                    .fontSize(11)
                    .fontFamily('monospace')
                    .fontColor($r('app.color.text_tertiary'))
                }
              }
              .layoutWeight(1)
              .alignItems(HorizontalAlign.Start)
            }
            .width('100%')
            .alignItems(VerticalAlign.Top)

            if (this.view.adviceKey !== '') {
              Text(adviceText(this.view.adviceKey))
                .fontSize(13)
                .lineHeight(18)
                .fontColor($r('app.color.text_secondary'))
                .width('100%')
            }

            if (this.outcomeHeadline !== '' && (this.view.phaseKey !== 'backup_phase_idle' || this.historyState !== 'none')) {
              Divider().color($r('app.color.divider'))
              Text(this.outcomeHeadline)
                .fontSize(13)
                .fontWeight(FontWeight.Bold)
                .lineHeight(19)
                .fontColor($r('app.color.text_primary'))
                .width('100%')
              ForEach(this.outcomeLines, (line: string) => {
                Text(line)
                  .fontSize(12)
                  .lineHeight(18)
                  .fontColor($r('app.color.text_secondary'))
                  .width('100%')
              }, (line: string, index: number) => index.toString())
              Text($r('app.string.home_verify_on_pc'))
                .fontSize(12)
                .lineHeight(17)
                .fontColor($r('app.color.accent'))
                .backgroundColor($r('app.color.accent_soft'))
                .borderRadius(10)
                .padding(10)
                .width('100%')
            }
          }
          .width('100%')
          .padding(16)
          .borderRadius(16)
          .backgroundColor($r('app.color.card_background'))
          .alignItems(HorizontalAlign.Start)

          // Grant management (only when a current or earlier grant exists)
          if (this.knownCount > 0 || this.view.canForgetCurrent || this.view.offerManagement) {
            Column({ space: 8 }) {
              Text($r('app.string.backup_grants_title'))
                .fontSize(15)
                .fontWeight(FontWeight.Bold)
                .fontColor($r('app.color.text_primary'))
              Text($r('app.string.backup_grants_known', this.knownCount))
                .fontSize(13)
                .fontColor($r('app.color.text_secondary'))
              if (this.view.canForgetKnown) {
                Button($r('app.string.backup_forget_known'))
                  .width('100%')
                  .constraintSize({ minHeight: 44 })
                  .borderRadius(22)
                  .fontSize(14)
                  .fontWeight(FontWeight.Bold)
                  .backgroundColor($r('app.color.chip_neutral_bg'))
                  .fontColor($r('app.color.accent'))
                  .enabled(this.view.canForgetKnown)
                  .onClick(() => {
                    this.confirm($r('app.string.backup_forget_known'), $r('app.string.backup_forget_known_confirm'),
                      $r('app.string.backup_forget_action'), () => { this.onForgetKnown(); });
                  })
              }
              if (this.view.canForgetCurrent) {
                Button($r('app.string.backup_forget_current'))
                  .width('100%')
                  .constraintSize({ minHeight: 44 })
                  .borderRadius(22)
                  .fontSize(14)
                  .fontWeight(FontWeight.Bold)
                  .backgroundColor($r('app.color.chip_neutral_bg'))
                  .fontColor($r('app.color.accent'))
                  .enabled(this.view.canForgetCurrent)
                  .onClick(() => {
                    this.confirm($r('app.string.backup_forget_current'), $r('app.string.backup_forget_current_confirm'),
                      $r('app.string.backup_forget_action'), () => { this.onForgetCurrent(); });
                  })
              }
              Text($r('app.string.backup_grants_note'))
                .fontSize(12)
                .fontColor($r('app.color.text_tertiary'))
                .width('100%')
            }
            .width('100%')
            .padding(16)
            .borderRadius(16)
            .backgroundColor($r('app.color.card_background'))
            .alignItems(HorizontalAlign.Start)
          }

          // Collapsible quick guide for setting up Syncthing on PC
          Column({ space: 8 }) {
            Row({ space: 8 }) {
              Text($r('app.string.home_syncthing_help_title'))
                .fontSize(14)
                .fontWeight(FontWeight.Bold)
                .fontColor($r('app.color.text_primary'))
                .layoutWeight(1)
              Text(this.pcGuideExpanded ? $r('app.string.settings_diag_collapse') : $r('app.string.settings_diag_expand'))
                .fontSize(13)
                .fontWeight(FontWeight.Medium)
                .fontColor($r('app.color.accent'))
            }
            .width('100%')
            .alignItems(VerticalAlign.Center)
            .onClick(() => { this.pcGuideExpanded = !this.pcGuideExpanded; })

            if (this.pcGuideExpanded) {
              Divider().color($r('app.color.divider'))
              Text($r('app.string.home_syncthing_help_body'))
                .fontSize(13)
                .lineHeight(20)
                .fontColor($r('app.color.text_secondary'))
                .width('100%')
            }
          }
          .width('100%')
          .padding(16)
          .borderRadius(16)
          .backgroundColor($r('app.color.card_background'))
          .alignItems(HorizontalAlign.Start)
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

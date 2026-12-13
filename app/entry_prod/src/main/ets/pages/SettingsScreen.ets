import { DiagnosticRow } from '../model/AppViewModel';
import { diagnosticValueResource } from './DiagnosticText';

/**
 * Screen 4 of 4: application overview, closed beta notice and collapsible safe diagnostics.
 *
 * The diagnostic values come from the adapter snapshot only. The adapter never
 * exposes a raw Error.message, so the table cannot leak paths, keys or peer
 * addresses. The stable codes are localized here; the core summary is never
 * shown raw.
 */
@ComponentV2
export struct SettingsScreen {
  @Param rows: DiagnosticRow[] = [];
  @Param restartDemanded: boolean | undefined = undefined;
  @Param appVersion: string = '';
  @Param refreshEnabled: boolean = false;
  @Param selectedLanguage: string = 'en-US';
  @Event onSelectLanguage: (lang: string) => void = () => {};
  @Event onRefresh: () => void = () => {};
  @Event onOpenDevices: () => void = () => {};

  @Local private faqExpanded: boolean = false;
  @Local private diagnosticsExpanded: boolean = false;

  /** Static mapping of the diagnostic row keys onto system resources. */
  private labelResource(key: string): Resource {
    switch (key) {
      case 'diag_state':
        return $r('app.string.diag_state');
      case 'diag_issue':
        return $r('app.string.diag_issue');
      case 'diag_summary':
        return $r('app.string.diag_summary');
      case 'diag_restart':
        return $r('app.string.diag_restart');
      case 'diag_catalog':
        return $r('app.string.diag_catalog');
      case 'diag_schema':
        return $r('app.string.diag_schema');
      case 'diag_leases':
        return $r('app.string.diag_leases');
      case 'diag_fs':
        return $r('app.string.diag_fs');
      case 'diag_last_transition':
        return $r('app.string.diag_last_transition');
      case 'diag_last_outcome':
        return $r('app.string.diag_last_outcome');
      default:
        return $r('app.string.diag_state');
    }
  }

  build() {
    Scroll() {
      Column({ space: 12 }) {
        Column({ space: 10 }) {
          Row({ space: 10 }) {
            Image($r('app.media.icon'))
              .width(32)
              .height(32)
              .borderRadius(8)
              .accessibilityLevel('no')
            Column({ space: 2 }) {
              Text($r('app.string.app_name'))
                .fontSize(16)
                .fontWeight(FontWeight.Bold)
                .fontColor($r('app.color.text_primary'))
              Text(this.appVersion.length > 0 ? this.appVersion : $r('app.string.value_unknown'))
                .fontSize(12)
                .fontColor($r('app.color.text_secondary'))
            }
            .layoutWeight(1)
            .alignItems(HorizontalAlign.Start)
          }
          .width('100%')
          .alignItems(VerticalAlign.Center)

          Divider().color($r('app.color.divider'))

          Row() {
            Text($r('app.string.settings_version_name'))
              .fontSize(13)
              .fontColor($r('app.color.text_secondary'))
              .layoutWeight(1)
            Text(this.appVersion.length > 0 ? this.appVersion : $r('app.string.value_unknown'))
              .fontSize(13)
              .fontColor($r('app.color.text_primary'))
              .textAlign(TextAlign.End)
              .layoutWeight(1)
          }
          .width('100%')
          .alignItems(VerticalAlign.Top)
          .accessibilityGroup(true)

          Column({ space: 6 }) {
            Text($r('app.string.settings_language_title'))
              .fontSize(13)
              .fontColor($r('app.color.text_secondary'))
            Row({ space: 8 }) {
              Button('English')
                .layoutWeight(1)
                .height(34)
                .borderRadius(17)
                .fontSize(12)
                .fontWeight(FontWeight.Bold)
                .backgroundColor(this.selectedLanguage === 'en-US' ? $r('app.color.accent') : $r('app.color.chip_neutral_bg'))
                .fontColor(this.selectedLanguage === 'en-US' ? $r('app.color.on_accent') : $r('app.color.text_primary'))
                .onClick(() => { this.onSelectLanguage('en-US'); })
              Button('Čeština')
                .layoutWeight(1)
                .height(34)
                .borderRadius(17)
                .fontSize(12)
                .fontWeight(FontWeight.Bold)
                .backgroundColor(this.selectedLanguage === 'cs-CZ' ? $r('app.color.accent') : $r('app.color.chip_neutral_bg'))
                .fontColor(this.selectedLanguage === 'cs-CZ' ? $r('app.color.on_accent') : $r('app.color.text_primary'))
                .onClick(() => { this.onSelectLanguage('cs-CZ'); })
              Button('中文')
                .layoutWeight(1)
                .height(34)
                .borderRadius(17)
                .fontSize(12)
                .fontWeight(FontWeight.Bold)
                .backgroundColor(this.selectedLanguage === 'zh-CN' ? $r('app.color.accent') : $r('app.color.chip_neutral_bg'))
                .fontColor(this.selectedLanguage === 'zh-CN' ? $r('app.color.on_accent') : $r('app.color.text_primary'))
                .onClick(() => { this.onSelectLanguage('zh-CN'); })
            }
            .width('100%')
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)

          Column({ space: 4 }) {
            Text($r('app.string.settings_beta_title'))
              .fontSize(13)
              .fontWeight(FontWeight.Bold)
              .fontColor($r('app.color.status_warn_text'))
            Text($r('app.string.settings_beta_notice'))
              .fontSize(12)
              .lineHeight(18)
              .fontColor($r('app.color.text_secondary'))
              .width('100%')
          }
          .width('100%')
          .padding(12)
          .borderRadius(12)
          .backgroundColor($r('app.color.status_warn_bg'))
          .alignItems(HorizontalAlign.Start)
        }
        .width('100%')
        .padding(16)
        .borderRadius(16)
        .backgroundColor($r('app.color.card_background'))
        .alignItems(HorizontalAlign.Start)

        if (this.restartDemanded === true) {
          Column({ space: 8 }) {
            Text($r('app.string.settings_restart_title'))
              .fontSize(16)
              .fontWeight(FontWeight.Bold)
              .fontColor($r('app.color.status_warn_text'))
            Text($r('app.string.settings_restart_needed'))
              .fontSize(13)
              .fontColor($r('app.color.text_secondary'))
              .width('100%')
          }
          .width('100%')
          .padding(16)
          .borderRadius(16)
          .backgroundColor($r('app.color.status_warn_bg'))
          .alignItems(HorizontalAlign.Start)
        }

        Column({ space: 10 }) {
          Row({ space: 8 }) {
            Text($r('app.string.settings_faq_title'))
              .fontSize(15)
              .fontWeight(FontWeight.Bold)
              .fontColor($r('app.color.text_primary'))
              .layoutWeight(1)
            Text(this.faqExpanded ? $r('app.string.settings_diag_collapse') : $r('app.string.settings_diag_expand'))
              .fontSize(13)
              .fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.accent'))
          }
          .width('100%')
          .padding({ top: 2, bottom: 2 })
          .alignItems(VerticalAlign.Center)
          .onClick(() => {
            this.faqExpanded = !this.faqExpanded;
          })

          if (this.faqExpanded) {
            Divider().color($r('app.color.divider'))

            Column({ space: 10 }) {
              Column({ space: 3 }) {
                Text($r('app.string.faq_q1'))
                  .fontSize(13).fontWeight(FontWeight.Bold).fontColor($r('app.color.text_primary'))
                Text($r('app.string.faq_a1'))
                  .fontSize(12).lineHeight(18).fontColor($r('app.color.text_secondary'))
              }.width('100%').alignItems(HorizontalAlign.Start)

              Column({ space: 3 }) {
                Text($r('app.string.faq_q2'))
                  .fontSize(13).fontWeight(FontWeight.Bold).fontColor($r('app.color.text_primary'))
                Text($r('app.string.faq_a2'))
                  .fontSize(12).lineHeight(18).fontColor($r('app.color.text_secondary'))
              }.width('100%').alignItems(HorizontalAlign.Start)

              Column({ space: 3 }) {
                Text($r('app.string.faq_q3'))
                  .fontSize(13).fontWeight(FontWeight.Bold).fontColor($r('app.color.text_primary'))
                Text($r('app.string.faq_a3'))
                  .fontSize(12).lineHeight(18).fontColor($r('app.color.text_secondary'))
              }.width('100%').alignItems(HorizontalAlign.Start)

              Column({ space: 3 }) {
                Text($r('app.string.faq_q4'))
                  .fontSize(13).fontWeight(FontWeight.Bold).fontColor($r('app.color.text_primary'))
                Text($r('app.string.faq_a4'))
                  .fontSize(12).lineHeight(18).fontColor($r('app.color.text_secondary'))
              }.width('100%').alignItems(HorizontalAlign.Start)
            }
            .width('100%')

            Button($r('app.string.home_peer_manage'))
              .width('100%')
              .constraintSize({ minHeight: 42 })
              .borderRadius(21)
              .fontSize(14)
              .fontWeight(FontWeight.Bold)
              .backgroundColor($r('app.color.chip_neutral_bg'))
              .fontColor($r('app.color.accent'))
              .onClick(() => { this.onOpenDevices(); })
          }
        }
        .width('100%')
        .padding(16)
        .borderRadius(16)
        .backgroundColor($r('app.color.card_background'))
        .alignItems(HorizontalAlign.Start)

        Column({ space: 10 }) {
          Row({ space: 8 }) {
            Text($r('app.string.settings_diag_section_title'))
              .fontSize(15)
              .fontWeight(FontWeight.Bold)
              .fontColor($r('app.color.text_primary'))
              .layoutWeight(1)
            Text(this.diagnosticsExpanded ? $r('app.string.settings_diag_collapse') : $r('app.string.settings_diag_expand'))
              .fontSize(13)
              .fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.accent'))
          }
          .width('100%')
          .padding({ top: 2, bottom: 2 })
          .alignItems(VerticalAlign.Center)
          .onClick(() => {
            this.diagnosticsExpanded = !this.diagnosticsExpanded;
          })

          if (this.diagnosticsExpanded) {
            Divider().color($r('app.color.divider'))

            if (this.rows.length === 0) {
              Text($r('app.string.diag_unavailable'))
                .fontSize(13)
                .fontColor($r('app.color.text_secondary'))
                .width('100%')
            } else {
              Column({ space: 6 }) {
                ForEach(this.rows, (row: DiagnosticRow) => {
                  Row() {
                    Text(this.labelResource(row.labelKey))
                      .fontSize(13)
                      .fontColor($r('app.color.text_secondary'))
                      .layoutWeight(1)
                    if (row.kind === 'unknown') {
                      Text($r('app.string.value_unknown'))
                        .fontSize(13)
                        .fontColor($r('app.color.text_primary'))
                        .fontWeight(FontWeight.Bold)
                        .textAlign(TextAlign.End)
                        .layoutWeight(1)
                    } else if (row.kind === 'resource') {
                      Text(diagnosticValueResource(row.valueKey))
                        .fontSize(13)
                        .fontColor($r('app.color.text_primary'))
                        .fontWeight(FontWeight.Bold)
                        .textAlign(TextAlign.End)
                        .layoutWeight(1)
                    } else {
                      Text(row.value)
                        .fontSize(13)
                        .fontColor($r('app.color.text_primary'))
                        .fontWeight(FontWeight.Bold)
                        .textAlign(TextAlign.End)
                        .layoutWeight(1)
                    }
                  }
                  .width('100%')
                  .padding({ left: 12, right: 12, top: 9, bottom: 9 })
                  .backgroundColor($r('app.color.app_background'))
                  .borderRadius(10)
                  .alignItems(VerticalAlign.Center)
                  .accessibilityGroup(true)
                }, (row: DiagnosticRow) => row.labelKey + '=' + row.kind + '=' + row.valueKey + '=' + row.value)
              }
              .width('100%')
            }

            Button($r('app.string.action_refresh'))
              .width('100%')
              .constraintSize({ minHeight: 44 })
              .borderRadius(22)
              .fontSize(14)
              .fontWeight(FontWeight.Bold)
              .backgroundColor(this.refreshEnabled ? $r('app.color.chip_neutral_bg') : $r('app.color.button_disabled_bg'))
              .fontColor(this.refreshEnabled ? $r('app.color.accent') : $r('app.color.button_disabled_text'))
              .enabled(this.refreshEnabled)
              .onClick(() => {
                this.onRefresh();
              })
          }
        }
        .width('100%')
        .padding(16)
        .borderRadius(16)
        .backgroundColor($r('app.color.card_background'))
        .alignItems(HorizontalAlign.Start)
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

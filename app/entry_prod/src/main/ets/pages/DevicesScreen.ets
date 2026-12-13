import { DiscoveredPeer } from '../model/LocalDiscovery';
import { connectionBackgroundColor, connectionLabelResource, connectionTextColor, pairErrorResource } from './DiagnosticText';

/**
 * Screen 2 of 4: this phone and the one paired computer.
 *
 * The screen only shows what it is given and reports what the user typed or pressed; every read and write of the identity and
 * peer records happens in the page that owns it (Index). A damaged identity or peer record is shown as damaged: the screen
 * offers an explicit, confirmed delete and never offers to create a new one in its place without that step.
 *
 * `stage` is the DevicesStage of the core: loading, no_identity, identity_corrupt, no_peer, peer_corrupt, peer_not_enrolled,
 * peer_ready.
 *
 * A local catalog failure is shown as a catalog failure, never as a failed connection: the connection chip uses the shared
 * connection mapping.
 */
@ComponentV2
export struct DevicesScreen {
  @Param connection: string = 'unknown';
  @Param stage: string = 'loading';
  @Param ownDeviceId: string = '';
  @Param peerName: string = '';
  @Param peerAddress: string = '';
  @Param peerFolder: string = '';
  @Param peerDeviceId: string = '';
  @Param busy: boolean = false;
  @Param errorCode: string = '';
  @Event onCreateIdentity: () => void = () => {};
  @Event onResetIdentity: () => void = () => {};
  @Event onPair: (deviceId: string, address: string, port: string, folder: string, name: string) => void = () => {};
  @Event onEnroll: () => void = () => {};
  @Event onRemovePeer: () => void = () => {};

  @Param copyStatus: string = '';
  @Event onCopyIdentity: () => void = () => {};
  @Param pastedPeerId: string = '';
  @Param pasteNonce: number = 0;
  @Param pasteStatus: string = '';
  @Event onPastePeerId: () => void = () => {};
  @Param discoveredPeers: DiscoveredPeer[] = [];
  @Param discoveryActive: boolean = false;
  @Event onDone: () => void = () => {};

  @Local private deviceIdInput: string = '';
  @Local private addressInput: string = '';
  @Local private portInput: string = '22000';
  @Local private folderInput: string = '';
  @Local private nameInput: string = '';

  @Local private editingPeer: boolean = false;
  @Local private whereToFindExpanded: boolean = false;

  @Monitor('pasteNonce')
  onPastedChange(): void {
    if (this.pastedPeerId.length > 0) {
      this.deviceIdInput = this.pastedPeerId;
    }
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

  @Builder
  connectionChip() {
    Text(connectionLabelResource(this.connection))
      .fontSize(12)
      .fontWeight(FontWeight.Bold)
      .fontColor(connectionTextColor(this.connection))
      .backgroundColor(connectionBackgroundColor(this.connection))
      .borderRadius(12)
      .padding({ left: 10, right: 10, top: 4, bottom: 4 })
  }

  @Builder
  primaryButton(label: Resource, enabled: boolean, run: () => void) {
    Button(label)
      .width('100%')
      .constraintSize({ minHeight: 48 })
      .borderRadius(24)
      .fontSize(15)
      .fontWeight(FontWeight.Bold)
      .backgroundColor(enabled ? $r('app.color.accent') : $r('app.color.button_disabled_bg'))
      .fontColor(enabled ? $r('app.color.on_accent') : $r('app.color.button_disabled_text'))
      .enabled(enabled)
      .onClick(() => {
        run();
      })
  }

  @Builder
  dangerButton(label: Resource, enabled: boolean, run: () => void) {
    Button(label)
      .width('100%')
      .constraintSize({ minHeight: 48 })
      .borderRadius(24)
      .fontSize(15)
      .fontWeight(FontWeight.Bold)
      .backgroundColor($r('app.color.status_error_bg'))
      .fontColor($r('app.color.status_error_text'))
      .enabled(enabled)
      .onClick(() => {
        run();
      })
  }

  @Builder
  valueRow(label: Resource, value: string) {
    Column({ space: 2 }) {
      Text(label)
        .fontSize(12)
        .fontColor($r('app.color.text_tertiary'))
      Text(value)
        .fontSize(14)
        .fontColor($r('app.color.text_primary'))
        .copyOption(CopyOptions.LocalDevice)
        .width('100%')
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  field(label: Resource, placeholder: Resource, hint: Resource, value: string, numeric: boolean, change: (v: string) => void) {
    Column({ space: 4 }) {
      Text(label)
        .fontSize(12)
        .fontWeight(FontWeight.Medium)
        .fontColor($r('app.color.text_secondary'))
      TextInput({ text: value, placeholder: placeholder })
        .height(48)
        .backgroundColor($r('app.color.card_background'))
        .border({ width: 1, color: $r('app.color.divider'), radius: 24 })
        .fontColor($r('app.color.text_primary'))
        .placeholderColor($r('app.color.text_tertiary'))
        .fontSize(14)
        .type(numeric ? InputType.Number : InputType.Normal)
        .maxLength(128)
        .enabled(!this.busy)
        .onChange((v: string) => {
          change(v);
        })
      Text(hint)
        .fontSize(11)
        .lineHeight(15)
        .fontColor($r('app.color.text_tertiary'))
        .padding({ left: 8, right: 8 })
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  errorLine() {
    if (this.errorCode !== '') {
      Text(pairErrorResource(this.errorCode))
        .fontSize(13)
        .fontColor($r('app.color.status_error_text'))
        .backgroundColor($r('app.color.status_error_bg'))
        .borderRadius(12)
        .padding(12)
        .width('100%')
    }
  }

  @Builder
  identityCard() {
    Column({ space: 8 }) {
      Text($r('app.string.devices_local_title'))
        .fontSize(16)
        .fontWeight(FontWeight.Bold)
        .fontColor($r('app.color.text_primary'))
      if (this.stage === 'loading') {
        Text($r('app.string.devices_loading'))
          .fontSize(13)
          .fontColor($r('app.color.text_secondary'))
      } else if (this.stage === 'no_identity') {
        Row() {
          Image($r('app.media.pair_devices')).width(216).height(100).accessibilityLevel('no')
        }.width('100%').justifyContent(FlexAlign.Center)
        Text($r('app.string.devices_identity_none_text'))
          .fontSize(14).lineHeight(21).textAlign(TextAlign.Center)
          .fontColor($r('app.color.text_secondary')).width('100%').margin({ bottom: 8 })
        this.primaryButton($r('app.string.devices_identity_create'), !this.busy, () => {
          this.onCreateIdentity();
        })
        this.errorLine()
      } else if (this.stage === 'identity_corrupt') {
        Text($r('app.string.devices_identity_corrupt_title'))
          .fontSize(14)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.status_error_text'))
        Text($r('app.string.devices_identity_corrupt_text'))
          .fontSize(13)
          .fontColor($r('app.color.text_secondary'))
          .width('100%')
        this.dangerButton($r('app.string.devices_identity_reset'), !this.busy, () => {
          this.confirm($r('app.string.confirm_identity_title'), $r('app.string.confirm_identity_text'), $r('app.string.confirm_delete'), () => {
            this.onResetIdentity();
          });
        })
      } else {
        if (this.ownDeviceId.length === 63) {
          Column({ space: 10 }) {
            QRCode(this.ownDeviceId).width(150).height(150).color(Color.Black).backgroundColor(Color.White)
            Text(this.ownDeviceId)
              .fontFamily('monospace').fontSize(12).lineHeight(18).textAlign(TextAlign.Center)
              .fontColor($r('app.color.text_primary')).copyOption(CopyOptions.LocalDevice)
            Text($r('app.string.devices_copy_hint')).fontSize(12).fontColor($r('app.color.text_secondary'))
            Button(this.copyStatus === 'copied' ? $r('app.string.device_id_copied') :
              this.copyStatus === 'failed' ? $r('app.string.device_id_copy_failed') : $r('app.string.device_id_copy'))
              .height(42).width('100%').fontSize(15).fontWeight(FontWeight.Bold)
              .backgroundColor($r('app.color.chip_neutral_bg')).fontColor($r('app.color.accent'))
              .onClick(() => { this.onCopyIdentity(); })
          }.width('100%').padding({ top: 6 })
        }
      }
    }
    .width('100%')
    .padding(16)
    .borderRadius(16)
    .backgroundColor($r('app.color.card_background'))
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  peerCard() {
    Column({ space: 10 }) {
      Row() {
        Text($r('app.string.devices_peer_title')).fontSize(16).fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.text_primary')).layoutWeight(1)
        this.connectionChip()
      }.width('100%')
      if (this.stage === 'no_peer') {
        this.primaryButton($r('app.string.devices_add_peer'), !this.busy, () => { this.editingPeer = true; })
      } else if (this.stage === 'peer_not_enrolled' || this.stage === 'peer_ready') {
        this.valueRow($r('app.string.field_name'), this.peerName)
        this.valueRow($r('app.string.field_device_id'), this.peerDeviceId)
        this.valueRow($r('app.string.field_address'), this.peerAddress)
        this.valueRow($r('app.string.field_folder'), this.peerFolder)
        Text(this.stage === 'peer_ready' ? $r('app.string.devices_peer_ready') : $r('app.string.devices_peer_not_enrolled'))
          .fontSize(13)
          .fontColor(this.stage === 'peer_ready' ? $r('app.color.status_ok_text') : $r('app.color.status_warn_text'))
          .width('100%')
        this.errorLine()
        if (this.stage === 'peer_not_enrolled') {
          this.primaryButton($r('app.string.devices_enroll_button'), !this.busy, () => {
            this.onEnroll();
          })
        } else {
          this.primaryButton($r('app.string.devices_done_back'), !this.busy, () => {
            this.onDone();
          })
        }
        this.dangerButton($r('app.string.devices_peer_remove'), !this.busy, () => {
          this.confirm($r('app.string.confirm_peer_title'), $r('app.string.confirm_peer_text'), $r('app.string.confirm_remove'), () => {
            this.onRemovePeer();
          });
        })
      } else if (this.stage === 'peer_corrupt') {
        Text($r('app.string.devices_peer_corrupt_title'))
          .fontSize(14)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.status_error_text'))
        this.dangerButton($r('app.string.devices_peer_remove'), !this.busy, () => {
          this.confirm($r('app.string.confirm_peer_title'), $r('app.string.confirm_peer_text'), $r('app.string.confirm_remove'), () => {
            this.onRemovePeer();
          });
        })
      } else {
        Text(this.stage === 'no_identity' || this.stage === 'identity_corrupt' ? $r('app.string.devices_peer_needs_identity') : $r('app.string.devices_loading'))
          .fontSize(13)
          .fontColor($r('app.color.text_secondary'))
      }
    }
    .width('100%')
    .padding(16)
    .borderRadius(16)
    .backgroundColor($r('app.color.card_background'))
    .alignItems(HorizontalAlign.Start)
  }

  build() {
    Scroll() {
      Column({ space: 12 }) {
        if (this.stage === 'no_peer' && this.editingPeer) {
          Text($r('app.string.devices_add_peer')).fontSize(18).fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.text_primary')).width('100%')
          Text($r('app.string.devices_form_hint'))
            .fontSize(13)
            .lineHeight(18)
            .fontColor($r('app.color.text_secondary'))
            .width('100%')

          Column({ space: 8 }) {
            Text($r('app.string.devices_lan_title'))
              .fontSize(14)
              .fontWeight(FontWeight.Bold)
              .fontColor($r('app.color.text_primary'))
              .width('100%')
            if (this.discoveredPeers.length === 0) {
              Text(this.discoveryActive ? $r('app.string.devices_lan_searching') : $r('app.string.devices_lan_none'))
                .fontSize(12)
                .lineHeight(17)
                .fontColor($r('app.color.text_secondary'))
                .width('100%')
            } else {
              Text($r('app.string.devices_lan_hint'))
                .fontSize(12)
                .lineHeight(17)
                .fontColor($r('app.color.text_secondary'))
                .width('100%')
              ForEach(this.discoveredPeers, (peer: DiscoveredPeer) => {
                Row({ space: 8 }) {
                  Column({ space: 2 }) {
                    Text(peer.shortId)
                      .fontSize(13)
                      .fontFamily('monospace')
                      .fontWeight(FontWeight.Bold)
                      .fontColor($r('app.color.text_primary'))
                    Text(peer.address + ':' + peer.port.toString())
                      .fontSize(11)
                      .fontColor($r('app.color.text_tertiary'))
                  }
                  .layoutWeight(1)
                  .alignItems(HorizontalAlign.Start)

                  Button($r('app.string.devices_lan_fill'))
                    .height(34)
                    .padding({ left: 12, right: 12 })
                    .borderRadius(17)
                    .fontSize(12)
                    .fontWeight(FontWeight.Bold)
                    .backgroundColor($r('app.color.accent'))
                    .fontColor($r('app.color.on_accent'))
                    .enabled(!this.busy)
                    .onClick(() => {
                      this.deviceIdInput = peer.deviceId;
                      this.addressInput = peer.address;
                      this.portInput = peer.port.toString();
                    })
                }
                .width('100%')
                .padding(10)
                .borderRadius(12)
                .backgroundColor($r('app.color.app_background'))
                .alignItems(VerticalAlign.Center)
              }, (peer: DiscoveredPeer) => peer.deviceId + '@' + peer.address + ':' + peer.port.toString())
            }
          }
          .width('100%')
          .padding(14)
          .borderRadius(14)
          .backgroundColor($r('app.color.card_background'))
          .alignItems(HorizontalAlign.Start)

          Column({ space: 8 }) {
            Row({ space: 8 }) {
              Text($r('app.string.devices_where_to_find_title'))
                .fontSize(13)
                .fontWeight(FontWeight.Bold)
                .fontColor($r('app.color.accent'))
                .layoutWeight(1)
              Text(this.whereToFindExpanded ? $r('app.string.settings_diag_collapse') : $r('app.string.settings_diag_expand'))
                .fontSize(12)
                .fontWeight(FontWeight.Medium)
                .fontColor($r('app.color.accent'))
            }
            .width('100%')
            .alignItems(VerticalAlign.Center)
            .onClick(() => { this.whereToFindExpanded = !this.whereToFindExpanded; })

            if (this.whereToFindExpanded) {
              Text($r('app.string.devices_where_to_find_body'))
                .fontSize(12)
                .lineHeight(18)
                .fontColor($r('app.color.text_secondary'))
                .width('100%')
            }
          }
          .width('100%')
          .padding(12)
          .borderRadius(12)
          .backgroundColor($r('app.color.accent_soft'))
          .alignItems(HorizontalAlign.Start)

          this.field(
            $r('app.string.field_device_id'),
            $r('app.string.field_device_id_placeholder'),
            $r('app.string.field_device_id_hint'),
            this.deviceIdInput,
            false,
            (v: string) => { this.deviceIdInput = v; }
          )
          Row({ space: 10 }) {
            PasteButton({ text: PasteDescription.PASTE })
              .height(36)
              .fontSize(13)
              .backgroundColor($r('app.color.accent_soft'))
              .fontColor($r('app.color.accent'))
              .onClick((_event: ClickEvent, result: PasteButtonOnClickResult) => {
                if (result === PasteButtonOnClickResult.SUCCESS) {
                  this.onPastePeerId();
                }
              })
            if (this.pasteStatus === 'pasted') {
              Text($r('app.string.devices_paste_ok'))
                .fontSize(12)
                .fontColor($r('app.color.status_ok_text'))
                .layoutWeight(1)
            } else if (this.pasteStatus === 'empty') {
              Text($r('app.string.devices_paste_empty'))
                .fontSize(12)
                .fontColor($r('app.color.status_warn_text'))
                .layoutWeight(1)
            } else if (this.pasteStatus === 'failed') {
              Text($r('app.string.devices_paste_failed'))
                .fontSize(12)
                .fontColor($r('app.color.status_error_text'))
                .layoutWeight(1)
            }
          }
          .width('100%')
          .alignItems(VerticalAlign.Center)
          this.field(
            $r('app.string.field_address'),
            $r('app.string.field_address_placeholder'),
            $r('app.string.field_address_hint'),
            this.addressInput,
            false,
            (v: string) => { this.addressInput = v; }
          )
          this.field(
            $r('app.string.field_port'),
            $r('app.string.field_port_placeholder'),
            $r('app.string.field_port_hint'),
            this.portInput,
            true,
            (v: string) => { this.portInput = v; }
          )
          this.field(
            $r('app.string.field_folder'),
            $r('app.string.field_folder_placeholder'),
            $r('app.string.field_folder_hint'),
            this.folderInput,
            false,
            (v: string) => { this.folderInput = v; }
          )
          this.field(
            $r('app.string.field_name'),
            $r('app.string.field_name_placeholder'),
            $r('app.string.field_name_hint'),
            this.nameInput,
            false,
            (v: string) => { this.nameInput = v; }
          )
          this.errorLine()
          this.primaryButton($r('app.string.devices_pair_button'), !this.busy, () => {
            this.onPair(this.deviceIdInput, this.addressInput, this.portInput, this.folderInput, this.nameInput);
          })
          Button($r('app.string.confirm_cancel')).height(44).width('100%')
            .fontColor($r('app.color.accent')).backgroundColor($r('app.color.chip_neutral_bg'))
            .enabled(!this.busy).onClick(() => { this.editingPeer = false; })
        } else {
          Text($r('app.string.devices_quick_guide'))
            .fontSize(13)
            .lineHeight(19)
            .fontColor($r('app.color.text_secondary'))
            .width('100%')
            .padding({ left: 14, right: 14, top: 12, bottom: 12 })
            .borderRadius(12)
            .backgroundColor($r('app.color.accent_soft'))
          this.identityCard()
          this.peerCard()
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

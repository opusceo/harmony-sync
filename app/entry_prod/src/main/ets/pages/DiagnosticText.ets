/**
 * Localized texts of the stable diagnostic codes.
 *
 * The view model returns stable resource keys only. This module maps those
 * keys onto system string resources, so the Czech and English texts live in
 * the resource tables and the core stays untouched: the adapter summary is
 * English by design and is never shown as a raw value.
 *
 * Every `$r` argument must be a literal, therefore the mapping is a switch.
 */

export function diagnosticValueResource(key: string): Resource {
  switch (key) {
    case 'owner_busy': return $r('app.string.owner_busy');
    // Adapter states
    case 'state_uninitialized':
      return $r('app.string.state_uninitialized');
    case 'state_initializing':
      return $r('app.string.state_initializing');
    case 'state_ready':
      return $r('app.string.state_ready');
    case 'state_scanning':
      return $r('app.string.state_scanning');
    case 'state_transferring':
      return $r('app.string.state_transferring');
    case 'state_cancelling':
      return $r('app.string.state_cancelling');
    case 'state_closing':
      return $r('app.string.state_closing');
    case 'state_closed':
      return $r('app.string.state_closed');
    case 'state_degraded_quarantine':
      return $r('app.string.state_degraded_quarantine');
    case 'state_failed':
      return $r('app.string.state_failed');

    // Diagnostic issue codes
    case 'issue_none':
      return $r('app.string.issue_none');
    case 'issue_not_initialized':
      return $r('app.string.issue_not_initialized');
    case 'issue_already_running':
      return $r('app.string.issue_already_running');
    case 'issue_adapter_closed':
      return $r('app.string.issue_adapter_closed');
    case 'issue_catalog_open_failed':
      return $r('app.string.issue_catalog_open_failed');
    case 'issue_catalog_uncertain':
      return $r('app.string.issue_catalog_uncertain');
    case 'issue_lease_busy':
      return $r('app.string.issue_lease_busy');
    case 'issue_lease_uncertain':
      return $r('app.string.issue_lease_uncertain');
    case 'issue_fs_timeout_quarantine':
      return $r('app.string.issue_fs_timeout_quarantine');
    case 'issue_fs_uncertain':
      return $r('app.string.issue_fs_uncertain');
    case 'issue_config_missing':
      return $r('app.string.issue_config_missing');
    case 'issue_config_invalid':
      return $r('app.string.issue_config_invalid');
    case 'issue_network_failed':
      return $r('app.string.issue_network_failed');
    case 'issue_tls_rejected':
      return $r('app.string.issue_tls_rejected');
    case 'issue_cluster_refused':
      return $r('app.string.issue_cluster_refused');
    case 'issue_cancelled':
      return $r('app.string.issue_cancelled');
    case 'issue_restart_required':
      return $r('app.string.issue_restart_required');
    case 'issue_internal_error':
      return $r('app.string.issue_internal_error');

    // Safe summaries, localized from the same stable (code, state) pair
    case 'summary_uninitialized':
      return $r('app.string.summary_uninitialized');
    case 'summary_initializing':
      return $r('app.string.summary_initializing');
    case 'summary_scanning':
      return $r('app.string.summary_scanning');
    case 'summary_transferring':
      return $r('app.string.summary_transferring');
    case 'summary_closing':
      return $r('app.string.summary_closing');
    case 'summary_closed':
      return $r('app.string.summary_closed');
    case 'summary_ready':
      return $r('app.string.summary_ready');
    case 'summary_not_initialized':
      return $r('app.string.summary_not_initialized');
    case 'summary_already_running':
      return $r('app.string.summary_already_running');
    case 'summary_adapter_closed':
      return $r('app.string.summary_adapter_closed');
    case 'summary_catalog_open_failed':
      return $r('app.string.summary_catalog_open_failed');
    case 'summary_catalog_uncertain':
      return $r('app.string.summary_catalog_uncertain');
    case 'summary_lease_busy':
      return $r('app.string.summary_lease_busy');
    case 'summary_lease_uncertain':
      return $r('app.string.summary_lease_uncertain');
    case 'summary_fs_timeout_quarantine':
      return $r('app.string.summary_fs_timeout_quarantine');
    case 'summary_fs_uncertain':
      return $r('app.string.summary_fs_uncertain');
    case 'summary_config_missing':
      return $r('app.string.summary_config_missing');
    case 'summary_config_invalid':
      return $r('app.string.summary_config_invalid');
    case 'summary_network_failed':
      return $r('app.string.summary_network_failed');
    case 'summary_tls_rejected':
      return $r('app.string.summary_tls_rejected');
    case 'summary_cluster_refused':
      return $r('app.string.summary_cluster_refused');
    case 'summary_cancelled':
      return $r('app.string.summary_cancelled');
    case 'summary_restart_required':
      return $r('app.string.summary_restart_required');
    case 'summary_internal_error':
      return $r('app.string.summary_internal_error');

    // Catalog, filesystem and boolean values
    case 'catalog_ready':
      return $r('app.string.catalog_ready');
    case 'catalog_not_ready':
      return $r('app.string.catalog_not_ready');
    case 'catalog_uncertain':
      return $r('app.string.catalog_uncertain');
    case 'fs_ok':
      return $r('app.string.fs_ok');
    case 'fs_overdue':
      return $r('app.string.fs_overdue');
    case 'value_yes':
      return $r('app.string.value_yes');
    case 'value_no':
      return $r('app.string.value_no');

    // Last terminal outcome
    case 'operation_none':
      return $r('app.string.operation_none');
    case 'operation_scanned':
      return $r('app.string.operation_scanned');
    case 'operation_failed':
      return $r('app.string.operation_failed');
    case 'operation_cancelled':
      return $r('app.string.operation_cancelled');

    default:
      return $r('app.string.value_unknown');
  }
}

/** Label of a connection level. A catalog failure is never a network failure. */
export function connectionLabelResource(level: string): Resource {
  switch (level) {
    case 'busy':
      return $r('app.string.connection_busy');
    case 'error':
      return $r('app.string.connection_error');
    case 'catalog':
      return $r('app.string.connection_catalog');
    case 'local':
      return $r('app.string.connection_local');
    case 'degraded':
      return $r('app.string.connection_degraded');
    case 'none':
      return $r('app.string.connection_none');
    default:
      return $r('app.string.connection_unknown');
  }
}

/** Text colour of a connection chip. */
export function connectionTextColor(level: string): Resource {
  switch (level) {
    case 'busy':
      return $r('app.color.accent');
    case 'error':
      return $r('app.color.status_error_text');
    case 'catalog':
    case 'local':
    case 'degraded':
      return $r('app.color.status_warn_text');
    default:
      return $r('app.color.text_secondary');
  }
}

/** Background colour of a connection chip. */
export function connectionBackgroundColor(level: string): Resource {
  switch (level) {
    case 'busy':
      return $r('app.color.accent_soft');
    case 'error':
      return $r('app.color.status_error_bg');
    case 'catalog':
    case 'local':
    case 'degraded':
      return $r('app.color.status_warn_bg');
    default:
      return $r('app.color.chip_neutral_bg');
  }
}

/**
 * Text of a pairing result code (PairCode of the core). Every `$r` argument must be a literal, hence the switch.
 * An unknown code is shown as the generic unknown value, never as raw text.
 */
export function pairErrorResource(code: string): Resource {
  switch (code) {
    case 'DEVICE_ID_INVALID':
      return $r('app.string.pair_err_device_id_invalid');
    case 'ADDRESS_INVALID':
      return $r('app.string.pair_err_address_invalid');
    case 'PORT_INVALID':
      return $r('app.string.pair_err_port_invalid');
    case 'FOLDER_INVALID':
      return $r('app.string.pair_err_folder_invalid');
    case 'NAME_INVALID':
      return $r('app.string.pair_err_name_invalid');
    case 'IDENTITY_MISSING':
      return $r('app.string.pair_err_identity_missing');
    case 'IDENTITY_CORRUPT':
      return $r('app.string.pair_err_identity_corrupt');
    case 'SELF_PAIRING':
      return $r('app.string.pair_err_self_pairing');
    case 'PEER_EXISTS':
      return $r('app.string.pair_err_peer_exists');
    case 'PEER_CORRUPT':
      return $r('app.string.pair_err_peer_corrupt');
    case 'PEER_NOT_READY':
      return $r('app.string.pair_err_peer_not_ready');
    case 'FETCH_FAILED':
      return $r('app.string.pair_err_fetch_failed');
    case 'CERT_MISMATCH':
      return $r('app.string.pair_err_cert_mismatch');
    case 'CERT_INVALID':
      return $r('app.string.pair_err_cert_invalid');
    case 'STORE_FAILED':
      return $r('app.string.pair_err_store_failed');
    default:
      return $r('app.string.value_unknown');
  }
}

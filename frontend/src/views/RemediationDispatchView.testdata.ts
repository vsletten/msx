import type {
  FixPackPrecondition,
  FixPackSummary,
  RemediationDevice,
  RemediationDispatchOptions,
} from "../types";

/** The server's requirement list, in its shape: the licence is read from the tenant. */
export const requirements: FixPackPrecondition[] = [
  {
    key: "windows_enterprise_or_education_e3",
    label: "Windows licence for the device's user",
    check: "tenant",
    attest_without_primary_user: true,
    reason: "Read from the user's licences.",
    source_url: "https://learn.microsoft.com/intune/device-management/tools/deploy-remediations",
  },
  {
    key: "intune_management_extension",
    label: "Intune Management Extension installed",
    check: "attestation",
    attest_without_primary_user: false,
    reason: "Graph doesn't report it.",
    source_url: "https://learn.microsoft.com/intune/device-management/tools/deploy-remediations",
  },
  {
    key: "device_online",
    label: "Device online",
    check: "attestation",
    attest_without_primary_user: false,
    reason: "Graph reports only the last check-in.",
    source_url: "https://learn.microsoft.com/intune/device-management/tools/deploy-remediations",
  },
];

export const appPack: FixPackSummary = {
  id: "win32-grs-reset",
  display_name: "Reset Win32 app state",
  version: "1.0",
  description: "Reset stale app enforcement state.",
  symptom_classes: ["stuck-install", "grs-cooldown"],
  content_hash: "abcdef0123456789",
  preconditions: requirements,
  needs_app: true,
  parameters: [],
  class_key: "fix-pack:win32-grs-reset",
};

export const diskPack: FixPackSummary = {
  id: "disk-cleanup",
  display_name: "Reclaim storage",
  version: "1.1.0",
  description: "Remove stale temporary files.",
  symptom_classes: ["low-disk"],
  content_hash: "0123456789abcdef",
  preconditions: requirements,
  needs_app: false,
  parameters: [
    {
      name: "min_free_gb",
      label: "Minimum free space",
      unit: "GB",
      description: "Clean up when free space is below this.",
      default: 5,
      default_source: "this pack's default; Microsoft documents no threshold",
      minimum: 1,
    },
    {
      name: "min_age_days",
      label: "Minimum file age",
      unit: "days",
      description: "Remove files older than this.",
      default: 7,
      default_source: "this pack's default; Microsoft documents no age",
      minimum: 1,
    },
  ],
  class_key: "fix-pack:disk-cleanup",
};

export const device: RemediationDevice = {
  id: "device-1",
  device_name: "LAPTOP-01",
  operating_system: "Windows",
  compliance_state: "compliant",
  user_id: "26be570a-ae82-4189-b4e2-a37c6808512d",
  user_principal_name: "user1@contoso.example",
  last_sync_date_time: "2026-10-14T08:00:00Z",
};

export const userlessDevice: RemediationDevice = {
  ...device,
  id: "device-2",
  device_name: "KIOSK-01",
  user_id: null,
  user_principal_name: null,
  last_sync_date_time: null,
};

export function dispatchOptions(overrides: Partial<RemediationDispatchOptions> = {}): RemediationDispatchOptions {
  return {
    devices: [device],
    fix_packs: [appPack, diskPack],
    grants: [],
    dispatch_min_confidence: 0.8,
    dispatch_min_confidence_basis: "uncalibrated: msx has no outcome data yet to set it from; MSX_DISPATCH_MIN_CONFIDENCE sets it",
    ...overrides,
  };
}

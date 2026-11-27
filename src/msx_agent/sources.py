"""Microsoft Learn source registry.

Single place mapping every API surface the agent touches to the Learn page that
documents it. Receipts carry these URLs so every claim is provenance-linked not
just to the API response but to the public contract it was validated against.
docs/m365-permissions.md records each call with the page it cites.
"""

GRAPH = "https://graph.microsoft.com"
MDE_API = "https://api.security.microsoft.com"

SIGNIN_LIST = "https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-beta"
GRAPH_JSON_BATCHING = "https://learn.microsoft.com/graph/json-batching"
# Entra reporting (sign-in log) limits, and what to do when a read is throttled.
GRAPH_THROTTLING = (
    "https://learn.microsoft.com/graph/throttling-limits#identity-and-access-reports-best-practices"
)
APPLIED_CA_POLICY = (
    "https://learn.microsoft.com/graph/api/resources/appliedconditionalaccesspolicy"
    "?view=graph-rest-1.0"
)
CA_ERROR_CODES = "https://learn.microsoft.com/entra/identity-platform/reference-error-codes"
# An MCP caller's token for msx, exchanged for Graph and Defender tokens (m365/obo.py).
ON_BEHALF_OF = "https://learn.microsoft.com/entra/identity-platform/v2-oauth2-on-behalf-of-flow"
CA_SIGNIN_ERRORS = (
    "https://learn.microsoft.com/entra/identity/conditional-access/troubleshoot-conditional-access"
)
MANAGED_DEVICE_GET = (
    "https://learn.microsoft.com/graph/api/intune-devices-manageddevice-get?view=graph-rest-1.0"
)
# roleScopeTagIds is on the beta managedDevice only; v1.0 doesn't document it.
MANAGED_DEVICE_GET_BETA = (
    "https://learn.microsoft.com/graph/api/intune-devices-manageddevice-get?view=graph-rest-beta"
)
ROLE_SCOPE_TAG_LIST = (
    "https://learn.microsoft.com/graph/api/intune-rbac-rolescopetag-list?view=graph-rest-beta"
)
MANAGED_DEVICE_SYNC = (
    "https://learn.microsoft.com/graph/api/intune-devices-manageddevice-syncdevice"
    "?view=graph-rest-1.0"
)
WUFB_CONFIGURATION_UPDATE = (
    "https://learn.microsoft.com/graph/api/"
    "intune-deviceconfig-windowsupdateforbusinessconfiguration-update?view=graph-rest-1.0"
)
WUFB_CONFIGURATION_RESOURCE = (
    "https://learn.microsoft.com/graph/api/resources/"
    "intune-deviceconfig-windowsupdateforbusinessconfiguration?view=graph-rest-1.0"
)
WUFB_CONFIGURATION_ASSIGNMENTS = (
    "https://learn.microsoft.com/graph/api/"
    "intune-deviceconfig-deviceconfigurationassignment-list?view=graph-rest-1.0"
)
MANAGED_DEVICE_REBOOT = "https://learn.microsoft.com/graph/api/intune-devices-manageddevice-rebootnow?view=graph-rest-1.0"
# What the person at the device experiences when Intune restarts it (rebootNow).
INTUNE_RESTART_ACTION = "https://learn.microsoft.com/intune/device-management/actions/restart"
MANAGED_DEVICE_DEFENDER_SIGNATURES = (
    "https://learn.microsoft.com/graph/api/"
    "intune-devices-manageddevice-windowsdefenderupdatesignatures?view=graph-rest-1.0"
)
DEVICE_HEALTH_SCRIPT_CREATE = (
    "https://learn.microsoft.com/graph/api/"
    "intune-devices-devicehealthscript-create?view=graph-rest-beta"
)
ON_DEMAND_PROACTIVE_REMEDIATION = (
    "https://learn.microsoft.com/graph/api/"
    "intune-devices-manageddevice-initiateondemandproactiveremediation?view=graph-rest-beta"
)
DEVICE_HEALTH_SCRIPT_RUN_STATES = (
    "https://learn.microsoft.com/graph/api/"
    "intune-devices-devicehealthscriptdevicestate-list?view=graph-rest-beta"
)
DEVICE_HEALTH_SCRIPT_DEVICE_STATE = (
    "https://learn.microsoft.com/graph/api/resources/"
    "intune-devices-devicehealthscriptdevicestate?view=graph-rest-beta"
)
REMEDIATION_STATE_ENUM = (
    "https://learn.microsoft.com/graph/api/resources/"
    "intune-devices-remediationstate?view=graph-rest-beta"
)
RUN_STATE_ENUM = (
    "https://learn.microsoft.com/graph/api/resources/intune-shared-runstate?view=graph-rest-beta"
)
DEPLOY_REMEDIATIONS = (
    "https://learn.microsoft.com/intune/device-management/tools/deploy-remediations"
)
MANAGED_DEVICE_RESOURCE = "https://learn.microsoft.com/graph/api/resources/intune-devices-manageddevice?view=graph-rest-1.0"
DEVICE_MANAGEMENT_SETTINGS = (
    "https://learn.microsoft.com/graph/api/resources/"
    "intune-deviceconfig-devicemanagementsettings?view=graph-rest-1.0"
)
# "Compliance status validity period (days)": deviceComplianceCheckinThresholdDays.
COMPLIANCE_POLICY_SETTINGS = (
    "https://learn.microsoft.com/intune/device-security/compliance/overview"
)
MOBILE_APP_ASSIGN = (
    "https://learn.microsoft.com/graph/api/intune-apps-mobileapp-assign?view=graph-rest-1.0"
)
MOBILE_APP_ASSIGNMENTS = (
    "https://learn.microsoft.com/graph/api/intune-apps-mobileappassignment-list?view=graph-rest-1.0"
)
REMEDIATIONS_REQUIREMENTS = (
    "https://learn.microsoft.com/intune/intune-service/fundamentals/remediations"
)
DETECTED_APP = (
    "https://learn.microsoft.com/graph/api/resources/intune-devices-detectedapp?view=graph-rest-1.0"
)
DISCOVERED_APPS = "https://learn.microsoft.com/intune/app-management/discovered-apps"
RISKY_USERS_LIST = "https://learn.microsoft.com/graph/api/riskyuser-list?view=graph-rest-1.0"
LICENSE_DETAILS_LIST = (
    "https://learn.microsoft.com/graph/api/user-list-licensedetails?view=graph-rest-1.0"
)
USER_RESOURCE = "https://learn.microsoft.com/graph/api/resources/user?view=graph-rest-1.0"
# List users: "The default and maximum page sizes are 100 and 999 user objects".
USER_LIST = "https://learn.microsoft.com/graph/api/user-list?view=graph-rest-1.0"
# Advanced query capabilities, "User properties": startsWith on displayName, mail and
# userPrincipalName is supported by default, with no ConsistencyLevel header.
USER_FILTERS = "https://learn.microsoft.com/graph/aad-advanced-queries#user-properties"
USER_MEMBER_OF_LIST = "https://learn.microsoft.com/graph/api/user-list-memberof?view=graph-rest-1.0"
USER_APP_ROLE_ASSIGNMENTS_LIST = (
    "https://learn.microsoft.com/graph/api/user-list-approleassignments?view=graph-rest-1.0"
)
REVOKE_SIGN_IN_SESSIONS = (
    "https://learn.microsoft.com/graph/api/user-revokesigninsessions?view=graph-rest-1.0"
)
LICENSING_PLAN_REFERENCE = (
    "https://learn.microsoft.com/entra/identity/users/licensing-service-plan-reference"
)
MDE_VULN_BY_ID = "https://learn.microsoft.com/defender-endpoint/api/get-vulnerability-by-id"
MDE_VULNS = "https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities"
MDE_RECOMMENDATIONS = "https://learn.microsoft.com/defender-endpoint/api/get-all-recommendations"
MDE_RECOMMENDATION_BY_ID = (
    "https://learn.microsoft.com/defender-endpoint/api/get-recommendation-by-id"
)
MDE_MACHINES_BY_VULN = (
    "https://learn.microsoft.com/defender-endpoint/api/get-machines-by-vulnerability"
)
MDE_MACHINE = "https://learn.microsoft.com/defender-endpoint/api/machine"
MDE_MACHINES_LIST = "https://learn.microsoft.com/defender-endpoint/api/get-machines"
MDE_VULNERABILITIES_LIST = (
    "https://learn.microsoft.com/defender-endpoint/api/get-all-vulnerabilities"
)
MDE_SOFTWARE_INVENTORY = (
    "https://learn.microsoft.com/defender-endpoint/api/get-assessment-software-inventory"
)
# Defender's export of every device's vulnerabilities: regenerated every 6 hours, a
# snapshot without history ("customers must save the data in their own data storages").
MDE_VULN_EXPORT = (
    "https://learn.microsoft.com/defender-endpoint/api/get-assessment-software-vulnerabilities"
)
# Tenant facts that size msx's own windows (graph.live, chassis.diagnosis)
SIGNIN_RETENTION = (
    "https://learn.microsoft.com/entra/identity/monitoring-health/reference-reports-data-retention"
)
SUBSCRIBED_SKUS_LIST = (
    "https://learn.microsoft.com/graph/api/subscribedsku-list?view=graph-rest-1.0"
)
COMPLIANCE_STATE = (
    "https://learn.microsoft.com/graph/api/resources/"
    "intune-devices-compliancestate?view=graph-rest-1.0"
)
GROUP_POST = "https://learn.microsoft.com/graph/api/group-post-groups?view=graph-rest-1.0"
GROUP_ADD_MEMBERS = "https://learn.microsoft.com/graph/api/group-post-members?view=graph-rest-1.0"
GROUP_LIST_MEMBERS = "https://learn.microsoft.com/graph/api/group-list-members?view=graph-rest-1.0"
GROUP_REMOVE_MEMBER = (
    "https://learn.microsoft.com/graph/api/group-delete-members?view=graph-rest-1.0"
)
GROUP_RESOURCE = "https://learn.microsoft.com/graph/api/resources/group?view=graph-rest-1.0"
DEVICE_LIST = "https://learn.microsoft.com/graph/api/device-list?view=graph-rest-1.0"
WQUP_CREATE = (
    "https://learn.microsoft.com/graph/api/"
    "intune-softwareupdate-windowsqualityupdateprofile-create?view=graph-rest-beta"
)
WQUP_ASSIGN = (
    "https://learn.microsoft.com/graph/api/"
    "intune-softwareupdate-windowsqualityupdateprofile-assign?view=graph-rest-beta"
)
GROUP_ASSIGNMENT_TARGET = (
    "https://learn.microsoft.com/graph/api/resources/"
    "intune-shared-groupassignmenttarget?view=graph-rest-beta"
)
WQUP_LIST = (
    "https://learn.microsoft.com/graph/api/"
    "intune-softwareupdate-windowsqualityupdateprofile-list?view=graph-rest-beta"
)
EXPEDITE_POLICY_GUIDE = (
    "https://learn.microsoft.com/intune/device-updates/windows/configure-expedite-policy"
)

# Monitoring / reporting / RCA surfaces (see docs/monitoring-rca-design.md)
INTUNE_REPORT_EXPORT = (
    "https://learn.microsoft.com/intune/device-management/reports/export-graph-apis"
)
INTUNE_REPORT_NAMES = (
    "https://learn.microsoft.com/intune/device-management/reports/ref-graph-available-reports"
)
QUALITY_UPDATE_REPORT_COLUMNS = (
    "https://learn.microsoft.com/windows/deployment/windows-autopatch/monitor/"
    "windows-autopatch-windows-quality-update-status-report"
)
WU_COMMON_ERRORS = (
    "https://learn.microsoft.com/troubleshoot/windows-client/"
    "installing-updates-features-roles/common-windows-update-errors"
)
# Teams Workflows incoming webhooks: the Adaptive Card POST, 28 KB limit, throttling
TEAMS_WORKFLOWS_WEBHOOK = (
    "https://learn.microsoft.com/microsoftteams/platform/webhooks-and-connectors/how-to/"
    "add-incoming-webhook"
)
ADAPTIVE_CARD_TEXT = "https://learn.microsoft.com/adaptive-cards/authoring-cards/text-features"

# Apple fleet survival artifacts (expiry watchdog)
APPLE_PUSH_NOTIFICATION_CERTIFICATE = (
    "https://learn.microsoft.com/graph/api/resources/"
    "intune-devices-applepushnotificationcertificate?view=graph-rest-1.0"
)
APPLE_MDM_PUSH_CERTIFICATE_GUIDE = (
    "https://learn.microsoft.com/en-us/intune/device-enrollment/apple/create-mdm-push-certificate"
)
VPP_TOKEN = (
    "https://learn.microsoft.com/graph/api/resources/intune-onboarding-vpptoken?view=graph-rest-1.0"
)
DEP_ONBOARDING_SETTING = (
    "https://learn.microsoft.com/graph/api/resources/"
    "intune-enrollment-deponboardingsetting?view=graph-rest-beta"
)
# Connector status: Warning when a certificate or credential expires within seven days
INTUNE_TENANT_STATUS = "https://learn.microsoft.com/intune/governance/tenant-status"

# Windows Autopilot provisioning diagnosis (/beta, re-verify before live use)
AUTOPILOT_EVENT_RESOURCE = (
    "https://learn.microsoft.com/graph/api/resources/"
    "intune-troubleshooting-devicemanagementautopilotevent?view=graph-rest-beta"
)
AUTOPILOT_KNOWN_ISSUES = "https://learn.microsoft.com/autopilot/known-issues"
AUTOPILOT_TROUBLESHOOTING_FAQ = "https://learn.microsoft.com/autopilot/troubleshooting-faq"
WINDOWS_ENROLLMENT_ERRORS = (
    "https://learn.microsoft.com/troubleshoot/mem/intune/"
    "device-enrollment/troubleshoot-windows-enrollment-errors"
)

# The hosted /mcp as an Entra resource server (mcp/entra.py): which access tokens it accepts,
# from which keys, and how often it refreshes them.
ACCESS_TOKENS = "https://learn.microsoft.com/entra/identity-platform/access-tokens"
ACCESS_TOKEN_CLAIMS = (
    "https://learn.microsoft.com/entra/identity-platform/access-token-claims-reference"
)
SIGNING_KEY_ROLLOVER = "https://learn.microsoft.com/entra/identity-platform/signing-key-rollover"
IDENTIFIER_URI_RESTRICTIONS = (
    "https://learn.microsoft.com/entra/identity-platform/identifier-uri-restrictions"
)

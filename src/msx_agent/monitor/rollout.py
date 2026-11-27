"""A deployment report row: one device's state for a quality update.

Rows follow the documented quality-update status report columns (client
state/substate, hex error code, last check-in, Entra device id) that the Intune
report export API returns (POST /deviceManagement/reports/exportJobs with
reportName QualityUpdateDeviceStatusByPolicy). Root-cause analysis takes the
operator's failing row as its input.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class DeviceRow(BaseModel):
    device_name: str
    aad_device_id: str
    client_state: str
    client_substate: str
    hex_error_code: str | None = None
    last_check_in: datetime
    installed_time: datetime | None = None

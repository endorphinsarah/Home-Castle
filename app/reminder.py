"""Optional re-scan reminder (OFF by default).

A per-user Windows scheduled task that opens this app with --remind, which only shows a message box. It never scans.
Creating it is a state change on this PC, so it goes through an approval card showing the exact schtasks command.
"""
from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from xml.sax.saxutils import escape

TASK_NAME = "HomeHardening-Reminder"
_TIME = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def validate(every_days, time_hhmm):
    if isinstance(every_days, bool) or not isinstance(every_days, int) or not (1 <= every_days <= 365):
        raise ValueError("Reminder interval must be 1 to 365 days.")
    if not isinstance(time_hhmm, str) or not _TIME.match(time_hhmm):
        raise ValueError("Reminder time must look like 19:00.")


def build_task_xml(command: str, arguments: str, every_days: int, time_hhmm: str, start: dt.date | None = None) -> str:
    validate(every_days, time_hhmm)
    start = start or dt.date.today()
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Home Hardening: a gentle reminder to re-check your home network. It only shows a message and never scans.</Description></RegistrationInfo>
  <Triggers><CalendarTrigger><StartBoundary>{start.isoformat()}T{time_hhmm}:00</StartBoundary><Enabled>true</Enabled><ScheduleByDay><DaysInterval>{every_days}</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers>
  <Principals><Principal id="Author"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT5M</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>{escape(command)}</Command><Arguments>{escape(arguments)}</Arguments></Exec></Actions>
</Task>
"""


def create_argv(xml_path: Path) -> list[str]:
    return ["schtasks", "/Create", "/TN", TASK_NAME, "/XML", str(xml_path), "/F"]


def delete_argv() -> list[str]:
    return ["schtasks", "/Delete", "/TN", TASK_NAME, "/F"]


def check_argv(argv: list[str], data_dir: Path) -> None:
    """Independent whitelist right before running: only these two exact shapes, task name fixed, XML inside our data folder."""
    from errors import PolicyError
    if argv == delete_argv():
        return
    if len(argv) == 7 and argv[:5] == ["schtasks", "/Create", "/TN", TASK_NAME, "/XML"] and argv[6] == "/F":
        p = Path(argv[5]).resolve()
        if Path(data_dir).resolve() in p.parents and p.suffix == ".xml":
            return
    raise PolicyError("Refusing: that is not the reminder command.")

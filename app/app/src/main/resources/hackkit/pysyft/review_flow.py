"""Researcher and data owner on one device, connected by PySyft's practice storage (no account needed).

Between real people, replace the pair below with login_do(...) and login_ds(...) from syft_rds.
"""
import json
import sys
from pathlib import Path

from syft_rds import SyftRDSClient

work = Path(sys.argv[1])
(work / "mock.txt").write_text("30\n40\n", encoding="utf-8")
(work / "private.txt").write_text("21\n35\n64\n", encoding="utf-8")
(work / "readme.md").write_text("Fictional ages from a survey.", encoding="utf-8")

researcher, owner = SyftRDSClient.pair_with_mock_drive_service_connection(use_in_memory_cache=False, sync_automatically=False)
owner.create_dataset(
    name="survey", mock_path=work / "mock.txt", private_path=work / "private.txt",
    summary="Ages", readme_path=work / "readme.md", users=[researcher.email],
)
owner.sync()
researcher.sync()
visible = researcher.datasets.get("survey", datasite=owner.email).mock_files[0].read_text(encoding="utf-8")
print("Researcher sees mock data only:", visible.split())
assert "64" not in visible

researcher.submit_python_job(user=owner.email, code_path="analysis.py", job_name="average-age")
owner.sync()
job = owner.job_client.jobs[0]
print("Owner reads the code first. Status:", job.status)
job.approve()
owner.job_runner.process_approved_jobs()
print("Owner checks the output, then shares it")
owner.share_job_results(job, share_outputs_with_submitter=True)
owner.sync()
researcher.sync()

result = json.loads(Path(researcher.job_client.jobs[-1].output_paths[0]).read_text(encoding="utf-8"))
print("Researcher receives:", result)
assert result == {"people": 3, "average": 40.0}

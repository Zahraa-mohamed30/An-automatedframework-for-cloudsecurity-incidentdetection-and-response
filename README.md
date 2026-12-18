[README.txt](https://github.com/user-attachments/files/36553434/README.txt)
PROJECT: An Automated Framework for Cloud Security Monitoring and Incident Detection
STUDENT: Fatma Elzahraa Mohamed Elsayed - 23510611
SUPERVISOR: Dr. Ibrahim Gomaa
COURSE: TM471 A - Final Year Project
UNIVERSITY: Arab Open University - Egypt, Faculty of Computer Studies (Cyber Security)

CONTENTS
--------
elastic/
  compose.yaml ......................... Docker Compose for Elasticsearch, Kibana, Logstash, Filebeat
  filebeat/filebeat.yml ................ Filebeat inputs (local JSON files + AWS S3/CloudTrail bucket)
  logstash/pipeline/logstash.conf ...... Logstash pipeline: parse CloudTrail JSON, map ECS fields
  .env.example ......................... Environment variables template (copy to .env)
  block_api.py ......................... Flask API that blocks an IP (Elastic blocklist index)
  elastic_to_shuffle.py ................ Forwards Elastic detection alerts to the Shuffle webhook
  generate_cloudtrail_test_logs_fixed.py  Generates test CloudTrail events
  patch_virustotal.py / patch_dedupe.py  Helper patches for the Shuffle email/VirusTotal workflow
  dashboard/dashboard.ndjson ........... Kibana dashboard export (import via Saved Objects)
  dashboard/import.sh .................. Script that imports the dashboard
  dashboard/README.md .................. How the dashboard was built / imported
  certs/instances.yml .................. Certificate config used by elasticsearch-certutil
  blocklist.json ....................... Blocked IP list used by the block API
  sample-logs/ ......................... Sample log files (app.log, aws_cloudtrail.json)
  cloudtrail_test.ndjson ............... Generated CloudTrail test events
localstack/
  docker-compose.yml ................... LocalStack (S3, IAM, EC2, CloudTrail, SQS)
terraform/
  main.tf .............................. Provisions S3 bucket, bucket policy, IAM policy and CloudTrail
normal-activity/
  cloudtrail_gen.py .................... Generates normal AWS activity
  inject_attack.py ..................... Injects attack events (IAM changes, key creation, etc.)
  attack_labels.jsonl .................. Ground-truth labels for injected attacks

NOT INCLUDED (by design)
------------------------
- .env with real passwords, TLS private keys/certificates, and terraform.tfstate
- Third-party source: Elastic Stack Docker images, Shuffle SOAR, elastic/integrations clone
- Runtime data: venv, localstack/volume, Elasticsearch backup archive
- Kibana detection rules are stored inside Kibana, not in the project folder.
  To submit them: Kibana -> Security -> Detection rules -> Export (NDJSON).

HOW TO RUN (summary)
--------------------
1. cd localstack && docker compose up -d
2. cd terraform && terraform init && terraform apply
3. cd elastic && cp .env.example .env   (fill values) && docker compose up -d
4. Import elastic/dashboard/dashboard.ndjson in Kibana (Saved Objects)
5. Generate activity: python normal-activity/cloudtrail_gen.py
6. Inject attacks:     python normal-activity/inject_attack.py
7. Forward alerts:     python elastic/elastic_to_shuffle.py

# Production. Use a SEPARATE Google Cloud project and a separate state bucket. [project id TO CONFIRM]
project_id          = "REPLACE-WITH-PROD-PROJECT-ID"
env                 = "prod"
db_tier             = "db-custom-1-3840"
min_instances       = 1 # no cold start for staff
max_instances       = 5
deletion_protection = true

# Development. Run:  terraform apply -var-file=envs/dev.tfvars -var alert_email=<mailbox>
project_id          = "leadbox-508211"
env                 = "dev"
db_tier             = "db-f1-micro"
min_instances       = 0
max_instances       = 2
deletion_protection = false # throw-away environment only

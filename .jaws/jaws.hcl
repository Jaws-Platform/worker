contract_version = "0.17.0"
project          = "worker"

# JAWS's ECR Public repository for the Worker image. Each release pushes it
# under its version tag.
resource "worker" {
  uses        = "public-image"
  environment = "prod"
}

job "publish" {
  inputs = { repository = "worker" }
}

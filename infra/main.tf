# infra/main.tf — CONFIGURATION DURCIE (SECURE BY DEFAULT)
# Analyse statique uniquement (Checkov, Semgrep) : aucun "terraform apply" n'est execute.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "esiea-python-insecure-app"
  region  = "europe-west1"
}

locals {
  project_id  = "esiea-python-insecure-app"
  vpc_network = "projects/esiea-python-insecure-app/global/networks/default"
}

# -----------------------------------------------------------------------------
# 1. BUCKET DE STOCKAGE DURCI (prive, acces uniforme, versioning, journalise)
# -----------------------------------------------------------------------------
resource "google_storage_bucket" "app_uploads" {
  name                        = "esiea-python-insecure-app-uploads"
  location                    = "EU"
  force_destroy               = false      # Interdit de supprimer un bucket non vide par erreur
  uniform_bucket_level_access = true       # IAM uniquement, plus d'ACL objet par objet (CKV_GCP_29)
  public_access_prevention    = "enforced" # Impossible de le rendre public, meme par erreur (CKV_GCP_114)

  versioning {
    enabled = true # Restauration possible apres suppression / ransomware (CKV_GCP_78)
  }

  # Journal des acces envoye vers un bucket dedie (CKV_GCP_62)
  logging {
    log_bucket = google_storage_bucket.access_logs.name
  }
}

# Bucket qui recoit les journaux d'acces : meme durcissement que le bucket applicatif
# nosemgrep: terraform.gcp.security.gcp-cloud-storage-logging.gcp-cloud-storage-logging
resource "google_storage_bucket" "access_logs" {
  # checkov:skip=CKV_GCP_62:Bucket de destination des journaux d'acces, il ne se journalise pas lui-meme (boucle infinie). Ses acces sont traces par Cloud Audit Logs. Revu par AppSec, revue le 2027-06-11.
  name                        = "esiea-python-insecure-app-access-logs"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

# Moindre privilege : lecture accordee au SEUL compte de service de l'application (CKV_GCP_28)
resource "google_storage_bucket_iam_member" "app_sa_access" {
  bucket = google_storage_bucket.app_uploads.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:python-app-sa@esiea-python-insecure-app.iam.gserviceaccount.com"
}

# -----------------------------------------------------------------------------
# 2. PARE-FEU DURCI : SSH uniquement via le tunnel Google IAP (CKV_GCP_2)
# -----------------------------------------------------------------------------
resource "google_compute_firewall" "allow_ssh_iap" {
  name    = "python-app-allow-ssh-iap"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  # Plage officielle de Google Identity-Aware Proxy au lieu de 0.0.0.0/0 :
  # chaque connexion SSH passe par une authentification Google + IAM
  source_ranges = ["35.235.240.0/20"]
}

# -----------------------------------------------------------------------------
# 3. CLOUD SQL DURCI : privee, TLS obligatoire, sauvegardes, journalisation d'audit
# -----------------------------------------------------------------------------
resource "google_sql_database_instance" "app_db" {
  name                = "python-app-postgres-prod"
  database_version    = "POSTGRES_18" # Derniere version majeure (CKV_GCP_79)
  region              = "europe-west1"
  deletion_protection = true # Empeche un "terraform destroy" accidentel

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled    = false                 # Aucune IP publique (CKV_GCP_60, CKV_GCP_11)
      private_network = local.vpc_network     # Joignable uniquement depuis le VPC
      require_ssl     = true                  # TLS obligatoire (CKV_GCP_6)
      ssl_mode        = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
    }

    backup_configuration {
      enabled                        = true # Sauvegardes quotidiennes (CKV_GCP_14)
      point_in_time_recovery_enabled = true # Restauration a la minute pres
    }

    # Journalisation exigee par le CIS Google Cloud Benchmark (section 6.2)
    database_flags {
      name  = "log_checkpoints" # CKV_GCP_51
      value = "on"
    }
    database_flags {
      name  = "log_connections" # CKV_GCP_52
      value = "on"
    }
    database_flags {
      name  = "log_disconnections" # CKV_GCP_53
      value = "on"
    }
    database_flags {
      name  = "log_lock_waits" # CKV_GCP_54
      value = "on"
    }
    database_flags {
      name  = "log_hostname" # CKV_GCP_108
      value = "on"
    }
    database_flags {
      name  = "log_min_messages" # CKV_GCP_109
      value = "error"
    }
    database_flags {
      name  = "log_min_error_statement" # CKV_GCP_111
      value = "error"
    }
    database_flags {
      name  = "log_error_verbosity" # CKV_GCP_137
      value = "default"
    }
    database_flags {
      name  = "log_statement" # CKV_GCP_145
      value = "ddl"
    }
    database_flags {
      name  = "log_duration" # CKV2_GCP_13
      value = "on"
    }
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit" # CKV_GCP_110
      value = "on"
    }
  }
}

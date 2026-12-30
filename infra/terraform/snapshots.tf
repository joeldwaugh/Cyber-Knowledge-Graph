# Immutable (WORM) blob container for query snapshots, audit exports and neutral JSONL exports.
locals {
  sa_name = coalesce(var.snapshot_storage_account_name, substr(replace("${var.name_prefix}snap", "-", ""), 0, 24))
}

resource "azurerm_storage_account" "snapshots" {
  count                           = var.create_snapshot_storage ? 1 : 0
  name                            = local.sa_name
  resource_group_name             = local.rg_name
  location                        = var.location
  account_tier                    = "Standard"
  account_replication_type        = var.zone_redundant ? "ZRS" : "LRS"
  account_kind                    = "StorageV2"
  min_tls_version                 = "TLS1_2"
  shared_access_key_enabled       = false
  default_to_oauth_authentication = true
  allow_nested_items_to_be_public = false
  public_network_access_enabled   = var.public_network_access_enabled

  # Default deny. Reach the account through the private endpoint, not the public storage firewall.
  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices"]
  }

  blob_properties {
    versioning_enabled = true
    delete_retention_policy {
      days = 30
    }
    container_delete_retention_policy {
      days = 30
    }
  }
  tags = local.tags
}

resource "azurerm_storage_container" "snapshots" {
  count                 = var.create_snapshot_storage ? 1 : 0
  name                  = "atlas-snapshots"
  storage_account_id    = azurerm_storage_account.snapshots[0].id
  container_access_type = "private"
}

resource "azurerm_storage_container_immutability_policy" "snapshots" {
  count                                 = var.create_snapshot_storage ? 1 : 0
  storage_container_resource_manager_id = azurerm_storage_container.snapshots[0].id
  immutability_period_in_days           = var.snapshot_retention_days
  locked                                = var.lock_snapshot_policy
  protected_append_writes_all_enabled   = false
}

resource "azurerm_private_endpoint" "snapshots" {
  count               = var.create_snapshot_storage && var.private_endpoint_subnet_id != null ? 1 : 0
  name                = "${var.name_prefix}-snap-pe"
  location            = var.location
  resource_group_name = local.rg_name
  subnet_id           = var.private_endpoint_subnet_id

  private_service_connection {
    name                           = "${var.name_prefix}-snap-psc"
    private_connection_resource_id = azurerm_storage_account.snapshots[0].id
    subresource_names              = ["blob"]
    is_manual_connection           = false
  }

  dynamic "private_dns_zone_group" {
    for_each = length(var.private_dns_zone_ids.blob) > 0 ? [1] : []
    content {
      name                 = "blob"
      private_dns_zone_ids = var.private_dns_zone_ids.blob
    }
  }
  tags = local.tags
}

# Export job writes snapshots (Entra ID; no keys).
resource "azurerm_role_assignment" "export_blob_writer" {
  for_each             = var.create_snapshot_storage ? toset(local.principals.export_job) : toset([])
  scope                = azurerm_storage_container.snapshots[0].id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = each.value
}

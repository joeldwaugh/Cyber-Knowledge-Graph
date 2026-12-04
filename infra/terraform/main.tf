locals {
  account_name = coalesce(var.cosmos_account_name, "${var.name_prefix}-cosmos")
  rg_name      = var.create_resource_group ? azurerm_resource_group.this[0].name : data.azurerm_resource_group.this[0].name
  tags         = merge({ workload = "atlas-knowledge-graph", managed_by = "terraform" }, var.tags)

  # Containers: every one is partitioned on /pk (estate: pk = item id). Index policies are generated
  # from the LinkML schema (tools/gen_artifacts.py) so queries and indexes can't drift apart.
  containers = {
    frameworks = { index = jsondecode(file("${path.module}/generated/index-policy-frameworks.json")), pk = "/pk", restricted = false }
    tools      = { index = jsondecode(file("${path.module}/generated/index-policy-tools.json")), pk = "/pk", restricted = false }
    estate     = { index = jsondecode(file("${path.module}/generated/index-policy-estate.json")), pk = "/pk", restricted = true }
    leases     = { index = null, pk = "/id", restricted = true } # change-feed continuation tokens for the mirror job
  }
}

resource "azurerm_resource_group" "this" {
  count    = var.create_resource_group ? 1 : 0
  name     = var.resource_group_name
  location = var.location
  tags     = local.tags
}

data "azurerm_resource_group" "this" {
  count = var.create_resource_group ? 0 : 1
  name  = var.resource_group_name
}

# ---------------------------------------------------------------- account
resource "azurerm_cosmosdb_account" "this" {
  name                = local.account_name
  location            = var.location
  resource_group_name = local.rg_name
  offer_type          = "Standard"
  kind                = "GlobalDocumentDB"

  # Entra ID only: no account keys, no resource tokens, no key-based metadata writes.
  local_authentication_enabled       = false
  access_key_metadata_writes_enabled = false
  minimal_tls_version                = "Tls12"

  public_network_access_enabled         = var.public_network_access_enabled
  network_acl_bypass_for_azure_services = false
  is_virtual_network_filter_enabled     = false
  automatic_failover_enabled            = false
  multiple_write_locations_enabled      = false
  free_tier_enabled                     = false
  analytical_storage_enabled            = false

  consistency_policy {
    consistency_level = "Session"
  }

  geo_location {
    location          = var.location
    failover_priority = 0
    zone_redundant    = var.zone_redundant
  }

  backup {
    type = "Continuous"
    tier = var.backup_tier
  }

  tags = local.tags
}

resource "azurerm_cosmosdb_sql_database" "this" {
  name                = var.database_name
  resource_group_name = local.rg_name
  account_name        = azurerm_cosmosdb_account.this.name
}

resource "azurerm_cosmosdb_sql_container" "this" {
  for_each              = local.containers
  name                  = each.key
  resource_group_name   = local.rg_name
  account_name          = azurerm_cosmosdb_account.this.name
  database_name         = azurerm_cosmosdb_sql_database.this.name
  partition_key_paths   = [each.value.pk]
  partition_key_kind    = "Hash"
  partition_key_version = 2

  autoscale_settings {
    max_throughput = var.autoscale_max_ru[each.key]
  }

  dynamic "indexing_policy" {
    for_each = each.value.index == null ? [] : [each.value.index]
    content {
      indexing_mode = indexing_policy.value.indexingMode
      dynamic "included_path" {
        for_each = indexing_policy.value.includedPaths
        content {
          path = included_path.value.path
        }
      }
      dynamic "excluded_path" {
        for_each = indexing_policy.value.excludedPaths
        content {
          path = excluded_path.value.path
        }
      }
    }
  }
}

# ---------------------------------------------------------------- private endpoint (optional)
resource "azurerm_private_endpoint" "cosmos" {
  count               = var.private_endpoint_subnet_id == null ? 0 : 1
  name                = "${var.name_prefix}-cosmos-pe"
  location            = var.location
  resource_group_name = local.rg_name
  subnet_id           = var.private_endpoint_subnet_id

  private_service_connection {
    name                           = "${var.name_prefix}-cosmos-psc"
    private_connection_resource_id = azurerm_cosmosdb_account.this.id
    subresource_names              = ["Sql"]
    is_manual_connection           = false
  }

  dynamic "private_dns_zone_group" {
    for_each = length(var.private_dns_zone_ids.cosmos) > 0 ? [1] : []
    content {
      name                 = "cosmos"
      private_dns_zone_ids = var.private_dns_zone_ids.cosmos
    }
  }
  tags = local.tags
}

# ---------------------------------------------------------------- diagnostics
resource "azurerm_monitor_diagnostic_setting" "cosmos" {
  count                          = var.log_analytics_workspace_id == null ? 0 : 1
  name                           = "${var.name_prefix}-cosmos-diag"
  target_resource_id             = azurerm_cosmosdb_account.this.id
  log_analytics_workspace_id     = var.log_analytics_workspace_id
  log_analytics_destination_type = "Dedicated"

  # Data-plane requests (who read/wrote what), query runtime stats, partition key RU use, and
  # control-plane changes (RBAC, containers, network).
  enabled_log {
    category = "DataPlaneRequests"
  }
  enabled_log {
    category = "QueryRuntimeStatistics"
  }
  enabled_log {
    category = "PartitionKeyStatistics"
  }
  enabled_log {
    category = "PartitionKeyRUConsumption"
  }
  enabled_log {
    category = "ControlPlaneRequests"
  }
  enabled_metric {
    category = "Requests"
  }
}

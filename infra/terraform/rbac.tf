# Cosmos DB data-plane RBAC (Entra ID). Scopes are per container; estate roles are separate role
# definitions so they can be reviewed, assigned and audited on their own. Cosmos data-plane RBAC
# is container-granular: separation between "stage" and "promote" inside frameworks is enforced
# by the shelf lock, the code's separation-of-duties check and the gateway approval card.

locals {
  account_scope = azurerm_cosmosdb_account.this.id
  db_scope      = "${azurerm_cosmosdb_account.this.id}/dbs/${var.database_name}"
  scope         = { for k in keys(local.containers) : k => "${local.db_scope}/colls/${k}" }

  read_actions = [
    "Microsoft.DocumentDB/databaseAccounts/readMetadata",
    "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/read",
    "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/executeQuery",
    "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/readChangeFeed",
  ]
  # Write without delete: facts are closed (valid_to), never hard-deleted. Patch and transactional
  # batch are authorised as the underlying create / replace / upsert operations.
  write_actions = concat(local.read_actions, [
    "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/create",
    "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/replace",
    "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/upsert",
  ])

  role_defs = {
    estate_reader = { name = "Atlas Estate Reader (restricted)", scopes = [local.scope.estate], actions = local.read_actions }
    estate_writer = { name = "Atlas Estate Writer (restricted, no delete)", scopes = [local.scope.estate], actions = local.write_actions }
    fw_writer     = { name = "Atlas Frameworks Writer (no delete)", scopes = [local.scope.frameworks], actions = local.write_actions }
    tools_writer  = { name = "Atlas Tools Writer (no delete)", scopes = [local.scope.tools], actions = local.write_actions }
    leases_writer = { name = "Atlas Leases Writer", scopes = [local.scope.leases], actions = local.write_actions }
  }
  builtin_reader = "${azurerm_cosmosdb_account.this.id}/sqlRoleDefinitions/00000000-0000-0000-0000-000000000001"
}

resource "azurerm_cosmosdb_sql_role_definition" "this" {
  for_each            = local.role_defs
  role_definition_id  = uuidv5("url", "https://atlas-kg.example/roles/${local.account_name}/${each.key}")
  resource_group_name = local.rg_name
  account_name        = azurerm_cosmosdb_account.this.name
  name                = each.value.name
  type                = "CustomRole"
  assignable_scopes   = each.value.scopes
  permissions {
    data_actions = each.value.actions
  }
}

# ---------------------------------------------------------------- workload identities (optional)
locals {
  workloads = ["graph-mcp", "graph-mcp-estate", "admin-mcp", "framework-loader", "tool-sync", "estate-sync", "mirror-job", "export-job"]
}

resource "azurerm_user_assigned_identity" "this" {
  for_each            = var.create_managed_identities ? toset(local.workloads) : toset([])
  name                = "${var.name_prefix}-${each.key}"
  location            = var.location
  resource_group_name = local.rg_name
  tags                = local.tags
}

locals {
  mi = { for k, v in azurerm_user_assigned_identity.this : k => v.principal_id }
  mi_for = {
    graph_reader     = [for k in ["graph-mcp", "graph-mcp-estate"] : local.mi[k] if contains(keys(local.mi), k)]
    estate_reader    = [for k in ["graph-mcp-estate"] : local.mi[k] if contains(keys(local.mi), k)]
    framework_loader = [for k in ["framework-loader"] : local.mi[k] if contains(keys(local.mi), k)]
    promoter         = [for k in ["admin-mcp"] : local.mi[k] if contains(keys(local.mi), k)]
    tool_sync        = [for k in ["tool-sync"] : local.mi[k] if contains(keys(local.mi), k)]
    estate_sync      = [for k in ["estate-sync"] : local.mi[k] if contains(keys(local.mi), k)]
    mirror_job       = [for k in ["mirror-job"] : local.mi[k] if contains(keys(local.mi), k)]
    export_job       = [for k in ["export-job"] : local.mi[k] if contains(keys(local.mi), k)]
  }
  principals = {
    for r in keys(local.mi_for) : r => distinct(concat(local.mi_for[r], lookup(var.principal_ids, r, [])))
  }

  # (workload role, role definition id, container scope)
  grants = flatten([
    [for p in local.principals.graph_reader : [
      { k = "graph_reader-fw-${p}", p = p, role = local.builtin_reader, scope = local.scope.frameworks },
      { k = "graph_reader-tools-${p}", p = p, role = local.builtin_reader, scope = local.scope.tools },
    ]],
    [for p in local.principals.estate_reader : { k = "estate_reader-${p}", p = p, role = azurerm_cosmosdb_sql_role_definition.this["estate_reader"].id, scope = local.scope.estate }],
    [for p in local.principals.framework_loader : { k = "framework_loader-${p}", p = p, role = azurerm_cosmosdb_sql_role_definition.this["fw_writer"].id, scope = local.scope.frameworks }],
    [for p in local.principals.promoter : { k = "promoter-${p}", p = p, role = azurerm_cosmosdb_sql_role_definition.this["fw_writer"].id, scope = local.scope.frameworks }],
    [for p in local.principals.tool_sync : { k = "tool_sync-${p}", p = p, role = azurerm_cosmosdb_sql_role_definition.this["tools_writer"].id, scope = local.scope.tools }],
    [for p in local.principals.estate_sync : { k = "estate_sync-${p}", p = p, role = azurerm_cosmosdb_sql_role_definition.this["estate_writer"].id, scope = local.scope.estate }],
    [for p in local.principals.mirror_job : [
      { k = "mirror_job-estate-${p}", p = p, role = azurerm_cosmosdb_sql_role_definition.this["estate_writer"].id, scope = local.scope.estate },
      { k = "mirror_job-tools-${p}", p = p, role = azurerm_cosmosdb_sql_role_definition.this["tools_writer"].id, scope = local.scope.tools },
      { k = "mirror_job-leases-${p}", p = p, role = azurerm_cosmosdb_sql_role_definition.this["leases_writer"].id, scope = local.scope.leases },
    ]],
    [for p in local.principals.export_job : [
      { k = "export_job-fw-${p}", p = p, role = local.builtin_reader, scope = local.scope.frameworks },
      { k = "export_job-tools-${p}", p = p, role = local.builtin_reader, scope = local.scope.tools },
      { k = "export_job-estate-${p}", p = p, role = azurerm_cosmosdb_sql_role_definition.this["estate_reader"].id, scope = local.scope.estate },
    ]],
  ])
}

resource "azurerm_cosmosdb_sql_role_assignment" "this" {
  for_each            = { for g in local.grants : g.k => g }
  name                = uuidv5("url", "https://atlas-kg.example/assignments/${local.account_name}/${each.key}")
  resource_group_name = local.rg_name
  account_name        = azurerm_cosmosdb_account.this.name
  role_definition_id  = each.value.role
  principal_id        = each.value.p
  scope               = each.value.scope
}

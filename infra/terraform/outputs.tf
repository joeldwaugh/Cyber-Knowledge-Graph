output "cosmos_endpoint" {
  description = "Set as ATLAS_COSMOS_ENDPOINT for the loaders and MCP servers."
  value       = azurerm_cosmosdb_account.this.endpoint
}

output "cosmos_account_id" {
  value = azurerm_cosmosdb_account.this.id
}

output "database_name" {
  value = azurerm_cosmosdb_sql_database.this.name
}

output "container_ids" {
  value = { for k, v in azurerm_cosmosdb_sql_container.this : k => v.id }
}

output "role_definition_ids" {
  value = merge({ for k, v in azurerm_cosmosdb_sql_role_definition.this : k => v.id }, { builtin_data_reader = local.builtin_reader })
}

output "managed_identities" {
  description = "Client ids to configure on each workload (AZURE_CLIENT_ID for DefaultAzureCredential)."
  value       = { for k, v in azurerm_user_assigned_identity.this : k => { client_id = v.client_id, principal_id = v.principal_id, id = v.id } }
}

output "snapshot_container_url" {
  value = var.create_snapshot_storage ? azurerm_storage_container.snapshots[0].url : null
}

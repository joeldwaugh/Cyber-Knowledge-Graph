# ---------------------------------------------------------------- placement and names
variable "subscription_id" {
  description = "Azure subscription that hosts the graph (Commercial cloud)."
  type        = string
}

variable "location" {
  description = "Single Azure region for Phase 1 (e.g. eastus2)."
  type        = string
}

variable "resource_group_name" {
  description = "Resource group for every resource in this module."
  type        = string
}

variable "create_resource_group" {
  description = "Create the resource group (true) or use an existing one (false)."
  type        = bool
  default     = false
}

variable "name_prefix" {
  description = "Prefix for resource names, lowercase letters, digits and hyphens (e.g. atlas-kg-prod)."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9-]{3,30}$", var.name_prefix))
    error_message = "name_prefix must be 3-30 characters of lowercase letters, digits and hyphens."
  }
}

variable "cosmos_account_name" {
  description = "Cosmos DB account name (globally unique). Defaults to <name_prefix>-cosmos."
  type        = string
  default     = null
}

variable "database_name" {
  description = "Cosmos DB SQL database name."
  type        = string
  default     = "atlas"
}

variable "tags" {
  description = "Tags applied to every resource."
  type        = map(string)
  default     = {}
}

# ---------------------------------------------------------------- capacity and resilience
variable "zone_redundant" {
  description = "Zone redundancy for the single region (recommended where the region supports it)."
  type        = bool
  default     = true
}

variable "autoscale_max_ru" {
  description = "Autoscale maximum RU/s per container (minimum is 10% of this)."
  type        = map(number)
  default = {
    frameworks = 1000
    tools      = 1000
    estate     = 4000
    leases     = 1000
  }
}

variable "backup_tier" {
  description = "Continuous backup tier: Continuous7Days or Continuous30Days."
  type        = string
  default     = "Continuous7Days"
}

# ---------------------------------------------------------------- network
variable "public_network_access_enabled" {
  description = "Leave false; reach the account through a private endpoint."
  type        = bool
  default     = false
}

variable "private_endpoint_subnet_id" {
  description = "Subnet for the Cosmos DB (and snapshot storage) private endpoints. Null = no private endpoint."
  type        = string
  default     = null
}

variable "private_dns_zone_ids" {
  description = "Private DNS zone ids: cosmos = privatelink.documents.azure.com, blob = privatelink.blob.core.windows.net."
  type = object({
    cosmos = optional(list(string), [])
    blob   = optional(list(string), [])
  })
  default = {}
}

# ---------------------------------------------------------------- monitoring
variable "log_analytics_workspace_id" {
  description = "Log Analytics workspace for diagnostic settings (resource-specific tables). Null = none."
  type        = string
  default     = null
}

# ---------------------------------------------------------------- identities and data-plane RBAC
variable "create_managed_identities" {
  description = "Create one user-assigned managed identity per workload and grant it its role."
  type        = bool
  default     = true
}

variable "principal_ids" {
  description = <<-EOT
    Extra Entra principal object ids per workload role (for identities created elsewhere).
      graph_reader     read frameworks + tools (graph MCP server)
      estate_reader    read estate (RESTRICTED; graph MCP deployments allowed to answer estate questions)
      framework_loader write frameworks, no delete (atlas-load stage)
      promoter         write frameworks, no delete (admin MCP server; promotion also needs a gateway approval card)
      tool_sync        write tools, no delete
      estate_sync      write estate, no delete (RESTRICTED; runs inside the organisation only)
      mirror_job       read change feed + write mirrors in estate and tools + leases (RESTRICTED)
      export_job       read all containers for snapshots (RESTRICTED)
  EOT
  type = object({
    graph_reader     = optional(list(string), [])
    estate_reader    = optional(list(string), [])
    framework_loader = optional(list(string), [])
    promoter         = optional(list(string), [])
    tool_sync        = optional(list(string), [])
    estate_sync      = optional(list(string), [])
    mirror_job       = optional(list(string), [])
    export_job       = optional(list(string), [])
  })
  default = {}
}

# ---------------------------------------------------------------- snapshots
variable "create_snapshot_storage" {
  description = "Create a storage account with an immutable (WORM) container for query snapshots and exports."
  type        = bool
  default     = true
}

variable "snapshot_storage_account_name" {
  description = "Storage account name (3-24 lowercase letters and digits). Defaults to a name derived from name_prefix."
  type        = string
  default     = null
}

variable "snapshot_retention_days" {
  description = "Time-based immutability for snapshots (days)."
  type        = number
  default     = 365
}

variable "lock_snapshot_policy" {
  description = "Lock the immutability policy (irreversible). Leave false until retention is agreed."
  type        = bool
  default     = false
}

# SIEMbiosis's second boundary: what Splunk pulls, it only reads. Microsoft's own services write to the
# event hubs, Splunk reads them and reads incidents from Microsoft Graph, and nothing Splunk sent is sent
# back to it. In an HCP Terraform or Terraform Enterprise policy set these check every role assignment,
# Microsoft Graph permission and data export rule in a plan, whichever module or resource block it comes
# from.
policy {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 5.5.0, < 6.0.0"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = ">= 3.0.0, < 4.0.0"
    }
  }
}

resource_policy "azurerm_role_assignment" "siembiosis_hubs_are_only_read" {
  enforcement_level = "advisory"

  locals {
    # Azure Event Hubs Data Owner and Azure Event Hubs Data Sender, by name and by the id each has in
    # every tenant. A role given by id alone has no name until it is applied.
    writes_by_name = attrs.role_definition_name != null ? core::contains(["azure event hubs data owner", "azure event hubs data sender"], core::lower(attrs.role_definition_name)) : false
    writes_by_id = attrs.role_definition_id != null ? core::anytrue([
      for id in ["f526a384-b230-433a-b45c-95f59c4a2dec", "2b629674-e913-4c01-ae53-ef4638d8f975"] : core::endswith(core::lower(attrs.role_definition_id), id)
    ]) : false
  }

  enforce {
    condition     = core::anytrue([local.writes_by_name, local.writes_by_id]) == false
    error_message = "Set role_definition_name to Azure Event Hubs Data Receiver. Defender and the data export rule write to the hubs as Microsoft's own services, with no role, and Splunk only reads them. Ignore this for a hub of your own that something else writes to."
  }
}

resource_policy "azurerm_role_assignment" "siembiosis_hubs_are_read_at_the_hub" {
  enforcement_level = "advisory"

  # Only Azure Event Hubs Data Receiver, by name or by the id it has in every tenant.
  filter = core::anytrue([
    attrs.role_definition_name != null ? core::lower(attrs.role_definition_name) == "azure event hubs data receiver" : false,
    attrs.role_definition_id != null ? core::endswith(core::lower(attrs.role_definition_id), "a638d3c7-ab3a-418d-83e6-5f17a39d4fde") : false,
  ])

  enforce {
    # The id of a hub made in the same plan is not known until it is applied, so a new one is judged
    # after the apply.
    condition     = core::contains_substring(core::lower(attrs.scope), "/providers/microsoft.eventhub/namespaces/")
    error_message = "Set scope to an event hub or its namespace, not to a resource group or a subscription, so that Splunk reads the hubs it was given and no other."
  }
}

resource_policy "azuread_app_role_assignment" "siembiosis_microsoft_is_read_and_not_changed" {
  enforcement_level = "advisory"

  locals {
    # SecurityIncident.ReadWrite.All and SecurityAlert.ReadWrite.All, by the id each has in Microsoft
    # Graph in every tenant.
    changes = ["34bf0e97-1971-4929-b999-9e2442d941d7", "ed4fca05-be46-441f-9803-1873825f8fdb"]
  }

  enforce {
    condition     = core::contains(local.changes, core::lower(attrs.app_role_id)) == false
    error_message = "Set app_role_id to SecurityIncident.Read.All, not to SecurityIncident.ReadWrite.All or SecurityAlert.ReadWrite.All. Splunk reads Microsoft's incidents and changes none of them, until sync is built and switched on."
  }
}

resource_policy "azurerm_log_analytics_data_export_rule" "siembiosis_no_table_splunk_wrote_is_sent_back" {
  enforcement_level = "advisory"

  enforce {
    condition     = core::alltrue([for table in attrs.table_names : core::startswith(core::lower(table), "splunk") == false])
    error_message = "Take every table that begins with Splunk out of table_names. Splunk wrote those rows, so sending them back makes one event go round for ever, and both sides charge for it."
  }
}

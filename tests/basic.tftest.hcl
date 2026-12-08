mock_provider "azurerm" {
  mock_resource "azurerm_public_ip" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-app-test/providers/Microsoft.Network/publicIPAddresses/pip-appgw-app-test-1"
    }
  }

  mock_resource "azurerm_user_assigned_identity" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-app-test/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-appgw-app-test"
    }
  }

  mock_resource "azurerm_application_gateway" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-app-test/providers/Microsoft.Network/applicationGateways/appgw-app-test"
    }
  }
}

# Only required inputs plus the minimum listener chain; every optional input keeps its default.
variables {
  name                = "app"
  environment         = "test"
  location            = "Canada Central"
  resource_group_name = "rg-app-test"
  subnet_id           = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-app-test/providers/Microsoft.Network/virtualNetworks/vnet-app-test/subnets/snet-appgw"

  sku = {
    name     = "Standard_v2"
    tier     = "Standard_v2"
    capacity = 1
  }

  frontend_ip_configuration_name = "appgw-feip"

  frontend_port_settings = [{
    name = "appgw-feport-80"
    port = 80
  }]

  backend_address_pools = [{
    name         = "appgw-backend-pool"
    ip_addresses = ["10.0.0.4"]
  }]

  backend_http_settings = [{
    name                  = "appgw-http-settings"
    cookie_based_affinity = "Disabled"
    enable_https          = false
    request_timeout       = 30
  }]

  http_listeners = [{
    name               = "appgw-http-listener"
    frontend_port_name = "appgw-feport-80"
  }]

  request_routing_rules = [{
    name                       = "appgw-routing-rule"
    rule_type                  = "Basic"
    http_listener_name         = "appgw-http-listener"
    backend_address_pool_name  = "appgw-backend-pool"
    backend_http_settings_name = "appgw-http-settings"
    priority                   = 100
  }]
}

run "defaults" {
  command = plan

  assert {
    condition     = azurerm_application_gateway.main[0].http2_enabled == false
    error_message = "HTTP2 must be off by default."
  }

  assert {
    condition     = azurerm_application_gateway.main[0].sku[0].name == "Standard_v2"
    error_message = "SKU must be Standard_v2 when external_waf_enabled is false."
  }

  assert {
    condition     = one(azurerm_application_gateway.main[0].backend_http_settings).port == 80
    error_message = "An HTTP backend setting without port must default to 80."
  }

  assert {
    condition     = length(azurerm_user_assigned_identity.identity) == 1
    error_message = "A user assigned identity must be created when identity_ids is null."
  }

  assert {
    condition     = length(azurerm_monitor_diagnostic_setting.appgw-law) == 0
    error_message = "Diagnostic setting must be off by default."
  }

  assert {
    condition     = length(azurerm_private_endpoint.pep) == 0
    error_message = "Private endpoint must be off by default."
  }
}

run "http2_and_diagnostics" {
  command = plan

  variables {
    http2_enabled     = true
    enable_diagnostic = true
    workspace_id      = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-app-test/providers/Microsoft.OperationalInsights/workspaces/log-app-test"
  }

  assert {
    condition     = azurerm_application_gateway.main[0].http2_enabled == true
    error_message = "http2_enabled must reach the gateway."
  }

  assert {
    condition     = length(azurerm_monitor_diagnostic_setting.appgw-law) == 1
    error_message = "Diagnostic setting must be created when enable_diagnostic is true."
  }
}

run "disabled" {
  command = plan

  variables {
    enabled = false
  }

  assert {
    condition     = length(azurerm_application_gateway.main) == 0 && length(azurerm_public_ip.pip) == 0
    error_message = "enabled = false must create no gateway and no public IP."
  }
}

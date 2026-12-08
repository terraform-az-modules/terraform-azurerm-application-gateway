provider "azurerm" {
  features {}
}

##-----------------------------------------------------------------------------
## Minimum Application Gateway: one public frontend on port 80, one backend
## pool, one HTTP setting, one listener and one routing rule. The resource
## group and subnet IDs are placeholders; replace them with real values.
##-----------------------------------------------------------------------------
module "application-gateway" {
  source = "../../"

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

  frontend_port_settings = [
    {
      name = "appgw-feport-80"
      port = 80
    }
  ]

  backend_address_pools = [
    {
      name         = "appgw-backend-pool"
      ip_addresses = ["10.0.0.4"]
    }
  ]

  backend_http_settings = [
    {
      name                  = "appgw-http-settings"
      cookie_based_affinity = "Disabled"
      path                  = "/"
      port                  = 80
      enable_https          = false
      request_timeout       = 30
    }
  ]

  http_listeners = [
    {
      name               = "appgw-http-listener"
      frontend_port_name = "appgw-feport-80"
    }
  ]

  request_routing_rules = [
    {
      name                       = "appgw-routing-rule"
      rule_type                  = "Basic"
      http_listener_name         = "appgw-http-listener"
      backend_address_pool_name  = "appgw-backend-pool"
      backend_http_settings_name = "appgw-http-settings"
      priority                   = 100
    }
  ]
}

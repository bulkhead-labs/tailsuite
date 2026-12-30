# Synthetic.
devices = {
  server        = { tags = ["tag:prod"] }
  office-router = { tags = ["tag:router"], routes = ["10.20.0.0/24"] }
  depot-router  = { routes = ["10.30.0.0/16"] }
}

// The assistant may summarize notes that were shared.
permit (principal is Assistant, action == Action::"summarize", resource)
when { resource.shared };

// Only human editors may publish.
permit (principal is User in Role::"editor", action == Action::"publish", resource);

namespace Identity.Authorization.AspNetCore;

public sealed class DemoCallerOptions
{
    public string RoleName { get; set; } = string.Empty;

    internal const string RoleNameRule =
        $"{nameof(DemoCallerOptions)}.{nameof(RoleName)} is required and must not start or end with a space.";

    internal bool HasUsableRoleName =>
        !string.IsNullOrWhiteSpace(RoleName) && RoleName.Trim().Length == RoleName.Length;
}

namespace Identity.Authorization.AspNetCore;

public sealed class DemoCallerOptions
{
    public const string SectionName = "DemoCaller";

    public string RoleName { get; set; } = string.Empty;
}

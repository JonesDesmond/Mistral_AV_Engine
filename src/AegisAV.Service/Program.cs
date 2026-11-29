using AegisAV.Service;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "AegisAV.Service";
});
builder.Services.AddSingleton<ProtectionWorker>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ProtectionWorker>());

var host = builder.Build();
host.Run();

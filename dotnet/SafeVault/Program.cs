using Microsoft.AspNetCore.RateLimiting;
using System.Threading.RateLimiting;
using Microsoft.Data.Sqlite;

var connection=new SqliteConnectionStringBuilder {
    DataSource=Path.Combine(AppContext.BaseDirectory,"accounts.db")
}.ToString();
using var accounts=new Accounts(connection);
if(args.Length==2 && args[0]=="promote"){
    Console.WriteLine(accounts.Promote(args[1])?"Promoted. Sign in again.":"Account not found.");
    return;
}
var builder=WebApplication.CreateBuilder(args);
const string origin="http://127.0.0.1:5080";
builder.WebHost.UseUrls(origin);
builder.WebHost.ConfigureKestrel(k=>k.Limits.MaxRequestBodySize=4096);
builder.Services.ConfigureHttpJsonOptions(o=>o.SerializerOptions.PropertyNamingPolicy=null);
builder.Services.AddRateLimiter(options=>{
    options.RejectionStatusCode=429;
    options.AddFixedWindowLimiter("credentials",o=>{
        o.Window=TimeSpan.FromMinutes(1);
        o.PermitLimit=30;
        o.QueueLimit=0;
        o.QueueProcessingOrder=QueueProcessingOrder.OldestFirst;
    });
});
var app=builder.Build();
app.UseRouting();
app.UseRateLimiter();
app.Use(async (ctx,next)=>{
    ctx.Response.Headers["Cache-Control"]="no-store";
    ctx.Response.Headers["X-Content-Type-Options"]="nosniff";
    ctx.Response.Headers["Content-Security-Policy"]="default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'";
    if(ctx.Request.Host.Value!="127.0.0.1:5080" ||
        (HttpMethods.IsPost(ctx.Request.Method) &&
        (ctx.Request.Headers["Origin"].ToString()!=origin || !ctx.Request.HasJsonContentType()))){
        ctx.Response.StatusCode=403;return;
    }
    await next();
});
var assets=Path.Combine(AppContext.BaseDirectory,"wwwroot");
app.MapGet("/",()=>Results.File(Path.Combine(assets,"index.html"),"text/html"));
app.MapGet("/style.css",()=>Results.File(Path.Combine(assets,"style.css"),"text/css"));
app.MapGet("/ui.js",()=>Results.File(Path.Combine(assets,"ui.js"),"text/javascript"));
app.MapPost("/register",(Credentials c)=> accounts.Register(c)
    ? Results.Json("Account created. Sign in to continue.",statusCode:201)
    : Results.Json("Check the account details.",statusCode:400)).RequireRateLimiting("credentials");
app.MapPost("/login",(Credentials c,HttpContext ctx)=>{
    var id=accounts.Login(c);
    if(id is null)return Results.Json("Invalid credentials.",statusCode:401);
    ctx.Response.Cookies.Append("sid",id,new CookieOptions{HttpOnly=true,SameSite=SameSiteMode.Strict,
        MaxAge=TimeSpan.FromMinutes(15),Path="/"});
    return Results.Json("Signed in.");
}).RequireRateLimiting("credentials");
app.MapGet("/me",(HttpContext ctx)=>{
    var profile=accounts.Current(ctx.Request.Cookies["sid"]);
    if(profile is null)return Results.Json("Sign in first.",statusCode:401);
    return Results.Json(profile);
});
app.MapGet("/admin",(HttpContext ctx)=>{
    var id=ctx.Request.Cookies["sid"];
    if(accounts.Current(id) is null)return Results.Json("Sign in first.",statusCode:401);
    var list=accounts.DirectoryFor(id);
    if(list is null)return Results.Json("Admin permission required.",statusCode:403);
    return Results.Json(list);
});
app.MapPost("/logout",(HttpContext ctx)=>{
    accounts.Logout(ctx.Request.Cookies["sid"]);
    ctx.Response.Cookies.Delete("sid",new CookieOptions{Path="/"});
    return Results.Json("Signed out.");
});
app.Run();

using Microsoft.Data.Sqlite;
using Microsoft.AspNetCore.Identity;
using System.Text.RegularExpressions;
using System.Security.Cryptography;

public record Credentials(string? Username, string? Email, string? Password);
public record Profile(string Username,string Email,string Role);
public sealed class Accounts : IDisposable {
    private readonly SqliteConnection db;
    private readonly PasswordHasher<string> hasher = new();
    private readonly object gate = new();
    public Accounts(string connection) {
        db=new(connection);
        db.Open();
        using var cmd=db.CreateCommand();
        cmd.CommandText="""
            CREATE TABLE IF NOT EXISTS Users(
              UserID INTEGER PRIMARY KEY, Username TEXT UNIQUE NOT NULL COLLATE NOCASE,
              Email TEXT UNIQUE NOT NULL COLLATE NOCASE, PasswordHash TEXT NOT NULL,
              Role TEXT NOT NULL DEFAULT 'User' CHECK(Role IN ('User','Admin')),
              SessionKey TEXT, Expires INTEGER);
            """;
        cmd.ExecuteNonQuery();
    }
    public static bool ValidName(string? s) => s is {Length: >=4 and <=32}
        && Regex.IsMatch(s,@"\A[A-Za-z0-9_]+\z");
    public static bool ValidEmail(string? s) => s is {Length: <=254}
        && Regex.IsMatch(s,@"\A[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\z",
            RegexOptions.NonBacktracking);
    public bool Register(Credentials c) {
        if(!ValidName(c.Username)||!ValidEmail(c.Email)||c.Password is not {Length: >=12 and <=128})return false;
        var hash=hasher.HashPassword(c.Username!,c.Password);
        lock(gate){
            using var cmd=db.CreateCommand();
            cmd.CommandText="INSERT INTO Users(Username,Email,PasswordHash) VALUES($name,$mail,$hash) ON CONFLICT DO NOTHING";
            cmd.Parameters.AddWithValue("$name",c.Username!);
            cmd.Parameters.AddWithValue("$mail",c.Email!);
            cmd.Parameters.AddWithValue("$hash",hash);
            return cmd.ExecuteNonQuery()==1;
        }
    }
    private static string Digest(string id) =>
        Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(id)));
    public string? Login(Credentials c) {
        if(!ValidName(c.Username)||c.Password is not {Length: >=12 and <=128})return null;
        lock(gate){
            using var cmd=db.CreateCommand();
            cmd.CommandText="SELECT PasswordHash FROM Users WHERE Username=$name";
            cmd.Parameters.AddWithValue("$name",c.Username!);
            var stored=cmd.ExecuteScalar() as string;
            if(stored is null||hasher.VerifyHashedPassword(c.Username!,stored,c.Password)==PasswordVerificationResult.Failed)return null;
            var token=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            cmd.CommandText="UPDATE Users SET SessionKey=$key,Expires=unixepoch()+900 WHERE Username=$name";
            cmd.Parameters.AddWithValue("$key",Digest(token));
            cmd.ExecuteNonQuery();
            return token;
        }
    }
    public Profile? Current(string? token) {
        if(token is not {Length:64})return null;
        lock(gate){
            using var cmd=db.CreateCommand();
            cmd.CommandText="SELECT Username,Email,Role FROM Users WHERE SessionKey=$key AND Expires>unixepoch()";
            cmd.Parameters.AddWithValue("$key",Digest(token));
            using var row=cmd.ExecuteReader();
            return row.Read()?new Profile(row.GetString(0),row.GetString(1),row.GetString(2)):null;
        }
    }
    public void Logout(string? token) {
        if(token is null)return;
        lock(gate){
            using var cmd=db.CreateCommand();
            cmd.CommandText="UPDATE Users SET SessionKey=NULL,Expires=NULL WHERE SessionKey=$key";
            cmd.Parameters.AddWithValue("$key",Digest(token));
            cmd.ExecuteNonQuery();
        }
    }
    public bool Promote(string name) {
        if(!ValidName(name))return false;
        lock(gate){
            using var cmd=db.CreateCommand();
            cmd.CommandText="UPDATE Users SET Role='Admin', SessionKey=NULL, Expires=NULL WHERE Username=$name";
            cmd.Parameters.AddWithValue("$name",name);
            return cmd.ExecuteNonQuery()==1;
        }
    }
    public List<object>? DirectoryFor(string? token){
        lock(gate){
            if(Current(token)?.Role!="Admin")return null;
            using var cmd=db.CreateCommand();
            cmd.CommandText="SELECT Username,Role FROM Users ORDER BY Username";
            using var rows=cmd.ExecuteReader();
            List<object> result=new();
            while(rows.Read())result.Add(new {Username=rows.GetString(0),Role=rows.GetString(1)});
            return result;
        }
    }
    public void Dispose()=>db.Dispose();
}

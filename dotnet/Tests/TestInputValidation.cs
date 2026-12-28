using NUnit.Framework;

[TestFixture]
public class TestInputValidation {
    private Accounts store=null!;
    private static readonly Credentials Sample=new("demo_user","demo@example.test","Fictional passphrase 30!");
    [SetUp] public void Open()=>store=new Accounts("Data Source=:memory:");
    [TearDown] public void Close()=>store.Dispose();

    [Test] public void TestForSQLInjection(){
        Assert.That(store.Register(Sample),Is.True);
        Assert.That(store.Login(Sample with {Username="O'Neil;"}),Is.Null);
        Assert.That(store.Login(Sample),Is.Not.Null);
    }
    [Test] public void TestForXSS(){
        Assert.That(store.Register(Sample with {Username="<b>demo</b>"}),Is.False);
        Assert.That(store.Register(Sample with {Email="<b>@example.test"}),Is.False);
    }
    [TestCase("abc",false)]
    [TestCase("abcd",true)]
    [TestCase("test_user9",true)]
    [TestCase("test name",false)]
    public void Names(string name,bool expected)=>Assert.That(Accounts.ValidName(name),Is.EqualTo(expected));

    [Test] public void RejectDuplicateAndWrongPassword(){
        Assert.That(store.Register(Sample),Is.True);
        Assert.That(store.Register(Sample with {Username="DEMO_USER"}),Is.False);
        Assert.That(store.Login(Sample with {Password="Wrong demo passphrase"}),Is.Null);
    }
    [Test] public void OnlyAnAdminCanListAccounts(){
        store.Register(Sample);
        var id=store.Login(Sample);
        Assert.That(store.Current(id)?.Role,Is.EqualTo("User"));
        Assert.That(store.DirectoryFor(id),Is.Null);
        Assert.That(store.Promote("demo_user"),Is.True);
        Assert.That(store.Current(id),Is.Null);
        var admin=store.Login(Sample);
        Assert.That(store.DirectoryFor(admin),Has.Count.EqualTo(1));
        store.Logout(admin);
        Assert.That(store.Current(admin),Is.Null);
    }
}

using System;

class Program
{
    static void Main()
    {
        Console.Write("Enter port to listen on: ");
        int port = int.Parse(Console.ReadLine() ?? "9000");

        Server.Start(port);
    }
}

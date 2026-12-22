open System
open System.Text
open Basalt.Sdk

[<Struct; NoEquality; NoComparison>]
type Step =
    | Add of addVal: int
    | Scale of scaleVal: int
    override this.ToString() =
        match this with
        | Add n -> String.Concat("Add ", n.ToString())
        | Scale k -> String.Concat("Scale ", k.ToString())

let apply acc step =
    match step with
    | Add n -> acc + n
    | Scale k -> acc * k

[<EntryPoint>]
let main _argv =
    let mutable app : BasaltApp = null
    if not (BasaltApp.TryAttachCurrent(&app)) then
        1
    else
        let steps = [| Add 5; Scale 4; Add 22 |]
        let result = steps |> Array.fold apply 0
        GC.Collect()
        let line = String.Concat("FULLBCL_FS result=", result.ToString(), " argc=", app.ArgCount.ToString())
        Console.WriteLine(line)
        if not (isNull app.AppFs) then
            let bytes = Encoding.UTF8.GetBytes(line + "\n")
            let _ = app.AppFs.WriteAllBytes("/data", "result.txt", ReadOnlySpan<byte>(bytes))
            ()
        app.Exit(0)
        app.Dispose()
        0

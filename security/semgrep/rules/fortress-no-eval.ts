declare const userInput: string;
declare const body: string;

// ruleid: fortress-no-eval
eval(userInput);

// ruleid: fortress-no-eval
const fn = new Function("a", body);

// ruleid: fortress-no-eval
setTimeout("doSomething()", 100);

// ok: fortress-no-eval
const add = (a: number, b: number) => a + b;

// ok: fortress-no-eval
setTimeout(() => add(1, 2), 100);

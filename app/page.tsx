import { redirect } from "next/navigation";

export default function Home() {
  // Root langsung diarahkan ke konsol SOC.
  redirect("/dashboard");
}

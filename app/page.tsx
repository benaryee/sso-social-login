import { redirect } from "next/navigation";

export default function Home() {
  // Redirect root to the sign-in page
  redirect("/signin");
}